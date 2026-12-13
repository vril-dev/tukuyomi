package openapirules

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/getkin/kin-openapi/openapi2"
	"github.com/getkin/kin-openapi/openapi2conv"
	"github.com/getkin/kin-openapi/openapi3"
	"go.yaml.in/yaml/v4"
)

// Source formats.
const (
	FormatSwagger2 = "swagger2"
	FormatOpenAPI3 = "openapi3"
)

// Input limits. A description is uploaded by an operator, so the limits only
// keep a mistaken upload from exhausting memory.
const (
	MaxSourceFiles      = 64
	MaxSourceFileBytes  = 4 << 20
	MaxSourceTotalBytes = 16 << 20
)

var (
	ErrNoSource       = errors.New("no OpenAPI description was given")
	ErrAmbiguousMain  = errors.New("several files look like an OpenAPI description; choose the main file")
	ErrMainNotFound   = errors.New("the main file is not among the given files")
	ErrUnknownVersion = errors.New("the file is neither Swagger 2.0 nor OpenAPI 3")
)

// File is one uploaded file. Path is relative and uses "/".
type File struct {
	Path string
	Data []byte
}

// Loaded is the result of the load stage.
type Loaded struct {
	Doc      *openapi3.T
	Format   string
	Main     string
	SHA256   string
	Warnings []Warning
}

// Load reads the description. External references resolve only against
// files; any other reference fails.
func Load(files []File, main string) (*Loaded, error) {
	byPath, err := indexFiles(files)
	if err != nil {
		return nil, err
	}
	main, err = chooseMain(byPath, main)
	if err != nil {
		return nil, err
	}
	data := byPath[main]
	format, err := detectFormat(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", main, err)
	}

	loader := openapi3.NewLoader()
	loader.IsExternalRefsAllowed = true
	loader.ReadFromURIFunc = func(_ *openapi3.Loader, location *url.URL) ([]byte, error) {
		return readSuppliedFile(byPath, location)
	}
	location := &url.URL{Path: main}

	var doc *openapi3.T
	switch format {
	case FormatSwagger2:
		var doc2 openapi2.T
		if err := openapi2.UnmarshalFromData(data, &doc2); err != nil {
			return nil, fmt.Errorf("%s: %w", main, err)
		}
		doc, err = openapi2conv.ToV3WithLoader(&doc2, loader, location)
		if err != nil {
			return nil, fmt.Errorf("%s: convert Swagger 2.0: %w", main, err)
		}
	default:
		doc, err = loader.LoadFromDataWithPath(data, location)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", main, err)
		}
	}

	out := &Loaded{Doc: doc, Format: format, Main: main, SHA256: sourceDigest(byPath)}
	if err := doc.Validate(context.Background(), openapi3.DisableExamplesValidation(), openapi3.DisableSchemaDefaultsValidation(), openapi3.DisableSchemaPatternValidation()); err != nil {
		out.Warnings = append(out.Warnings, Warning{
			At:      main,
			Code:    WarnSpecInvalid,
			Message: firstLine(err.Error()),
		})
	}
	return out, nil
}

func indexFiles(files []File) (map[string][]byte, error) {
	if len(files) == 0 {
		return nil, ErrNoSource
	}
	if len(files) > MaxSourceFiles {
		return nil, fmt.Errorf("too many files: %d (at most %d)", len(files), MaxSourceFiles)
	}
	byPath := make(map[string][]byte, len(files))
	total := 0
	for _, f := range files {
		p, err := cleanSourcePath(f.Path)
		if err != nil {
			return nil, err
		}
		if len(f.Data) > MaxSourceFileBytes {
			return nil, fmt.Errorf("%s: file is larger than %d bytes", p, MaxSourceFileBytes)
		}
		total += len(f.Data)
		if total > MaxSourceTotalBytes {
			return nil, fmt.Errorf("files are larger than %d bytes in total", MaxSourceTotalBytes)
		}
		if _, ok := byPath[p]; ok {
			return nil, fmt.Errorf("%s: file is given twice", p)
		}
		byPath[p] = f.Data
	}
	return byPath, nil
}

func cleanSourcePath(raw string) (string, error) {
	p := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	if p == "" {
		return "", errors.New("a file has no name")
	}
	if !utf8.ValidString(p) {
		return "", fmt.Errorf("%q: file name is not valid UTF-8", raw)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%q: file name has a control character", raw)
		}
	}
	if strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("%q: file name must be relative", raw)
	}
	clean := path.Clean(p)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("%q: file name leaves the upload", raw)
	}
	return clean, nil
}

func chooseMain(byPath map[string][]byte, main string) (string, error) {
	if strings.TrimSpace(main) != "" {
		p, err := cleanSourcePath(main)
		if err != nil {
			return "", err
		}
		if _, ok := byPath[p]; !ok {
			return "", fmt.Errorf("%s: %w", p, ErrMainNotFound)
		}
		return p, nil
	}
	if len(byPath) == 1 {
		for p := range byPath {
			return p, nil
		}
	}
	var candidates []string
	for p, data := range byPath {
		if _, err := detectFormat(data); err == nil {
			candidates = append(candidates, p)
		}
	}
	sort.Strings(candidates)
	if len(candidates) == 1 {
		return candidates[0], nil
	}
	return "", ErrAmbiguousMain
}

// detectFormat reads the top-level "swagger" or "openapi" field.
func detectFormat(data []byte) (string, error) {
	var head struct {
		Swagger any `yaml:"swagger"`
		OpenAPI any `yaml:"openapi"`
	}
	if err := yaml.Unmarshal(data, &head); err != nil {
		return "", fmt.Errorf("read YAML or JSON: %w", err)
	}
	if v := versionString(head.Swagger); v != "" {
		if v == "2.0" || v == "2" {
			return FormatSwagger2, nil
		}
		return "", fmt.Errorf("swagger %q: %w", v, ErrUnknownVersion)
	}
	if v := versionString(head.OpenAPI); strings.HasPrefix(v, "3.") {
		return FormatOpenAPI3, nil
	} else if v != "" {
		return "", fmt.Errorf("openapi %q: %w", v, ErrUnknownVersion)
	}
	return "", ErrUnknownVersion
}

func versionString(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int:
		return strconv.Itoa(t)
	default:
		return ""
	}
}

func readSuppliedFile(byPath map[string][]byte, location *url.URL) ([]byte, error) {
	if location == nil {
		return nil, errors.New("empty reference")
	}
	if location.Scheme != "" || location.Host != "" || location.Opaque != "" {
		return nil, fmt.Errorf("%s: references to URLs are not fetched; upload the file together with the description", location.Redacted())
	}
	p := path.Clean(strings.TrimPrefix(location.Path, "/"))
	if data, ok := byPath[p]; ok {
		return data, nil
	}
	return nil, fmt.Errorf("%s: referenced file was not uploaded", location.Path)
}

// sourceDigest is the sha256 of the main file when only one file was given,
// so it can be checked with sha256sum. For several files it covers every
// file in path order: name, length and contents.
func sourceDigest(byPath map[string][]byte) string {
	if len(byPath) == 1 {
		for _, data := range byPath {
			sum := sha256.Sum256(data)
			return hex.EncodeToString(sum[:])
		}
	}
	paths := make([]string, 0, len(byPath))
	for p := range byPath {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	h := sha256.New()
	for _, p := range paths {
		fmt.Fprintf(h, "%s\x00%d\x00", p, len(byPath[p]))
		h.Write(byPath[p])
	}
	return hex.EncodeToString(h.Sum(nil))
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}
