package handler

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/http/httpguts"

	"tukuyomi/internal/config"
)

// maxRequestHostBytes allows 255 bytes for the name and six for the port.
const maxRequestHostBytes = 261

const (
	nativeHTTP1MaxRequestHeaderBytes  = 1 << 20
	nativeHTTP1MaxResponseHeaderBytes = 1 << 20
	nativeHTTP1MaxTrailerBytes        = 64 << 10
	nativeHTTP1MaxChunkLineBytes      = 4096
)

var (
	errNativeHTTP1HeadersTooLarge     = errors.New("HTTP/1 headers exceed limit")
	errNativeHTTP1RequestLineTooLong  = errors.New("HTTP/1 request line exceeds limit")
	errNativeHTTP1HeaderFieldsTooMany = errors.New("HTTP/1 header fields exceed count limit")
)

func nativeHTTP1ParseRequestLine(line []byte) (method, target, proto []byte, err error) {
	raw, err := nativeHTTP1TrimCRLFLineBytes(line)
	if err != nil {
		return nil, nil, nil, err
	}
	firstSpace := bytes.IndexByte(raw, ' ')
	if firstSpace <= 0 {
		return nil, nil, nil, fmt.Errorf("invalid HTTP/1 request line")
	}
	secondSpaceRel := bytes.IndexByte(raw[firstSpace+1:], ' ')
	if secondSpaceRel <= 0 {
		return nil, nil, nil, fmt.Errorf("invalid HTTP/1 request line")
	}
	secondSpace := firstSpace + 1 + secondSpaceRel
	if secondSpace == len(raw)-1 || bytes.IndexByte(raw[secondSpace+1:], ' ') >= 0 {
		return nil, nil, nil, fmt.Errorf("invalid HTTP/1 request line")
	}
	method = raw[:firstSpace]
	target = raw[firstSpace+1 : secondSpace]
	proto = raw[secondSpace+1:]
	if !nativeHTTP1SafeTokenBytes(method) {
		return nil, nil, nil, fmt.Errorf("invalid HTTP/1 request method")
	}
	if !bytes.Equal(proto, []byte("HTTP/1.0")) && !bytes.Equal(proto, []byte("HTTP/1.1")) {
		return nil, nil, nil, fmt.Errorf("unsupported HTTP/1 request version %q", string(proto))
	}
	if err := nativeHTTP1ValidateRequestTarget(string(target), string(method)); err != nil {
		return nil, nil, nil, err
	}
	return method, target, proto, nil
}

func nativeHTTP1BuildRequest(br *bufio.Reader, maxHeaderBytes int, maxHeaderCount int, remoteAddr net.Addr, tlsState *tls.ConnectionState) (*http.Request, error) {
	if maxHeaderBytes <= 0 {
		maxHeaderBytes = nativeHTTP1MaxRequestHeaderBytes
	}
	if maxHeaderCount <= 0 {
		maxHeaderCount = config.DefaultServerMaxHeaderCount
	}
	line, err := nativeHTTP1ReadLineBytesLimited(br, maxHeaderBytes)
	if err != nil {
		if errors.Is(err, errNativeHTTP1HeadersTooLarge) {
			return nil, errNativeHTTP1RequestLineTooLong
		}
		return nil, err
	}
	methodRaw, targetRaw, protoRaw, err := nativeHTTP1ParseRequestLine(line)
	if err != nil {
		return nil, err
	}
	method := string(methodRaw)
	target := string(targetRaw)
	proto := string(protoRaw)
	major, minor := 1, 1
	if proto == "HTTP/1.0" {
		minor = 0
	}
	header, err := nativeHTTP1ReadRequestHeaderBlock(br, maxHeaderBytes-len(line), maxHeaderCount)
	if err != nil {
		return nil, err
	}
	host, err := nativeHTTP1ResolveRequestHost(header, target, method, minor)
	if err != nil {
		return nil, err
	}
	u, err := nativeHTTP1RequestURL(target, method)
	if err != nil {
		return nil, err
	}
	contentLength, hasContentLength, err := nativeHTTP1NormalizeContentLength(header)
	if err != nil {
		return nil, err
	}
	transferEncoding, err := nativeHTTP1NormalizeTransferEncoding(header)
	if err != nil {
		return nil, err
	}
	if len(transferEncoding) > 0 && hasContentLength {
		return nil, fmt.Errorf("HTTP/1 request cannot contain both Transfer-Encoding and Content-Length")
	}
	body := io.NopCloser(bytes.NewReader(nil))
	if len(transferEncoding) > 0 {
		body = io.NopCloser(&nativeHTTP1ChunkedReader{br: br, trailer: make(http.Header)})
		contentLength = -1
	} else if hasContentLength && contentLength > 0 {
		body = io.NopCloser(&nativeHTTP1ContentLengthReader{br: br, remaining: contentLength})
	}
	delete(header, "Host")
	req := &http.Request{
		Method:           method,
		URL:              u,
		Proto:            proto,
		ProtoMajor:       major,
		ProtoMinor:       minor,
		Header:           header,
		Body:             body,
		ContentLength:    contentLength,
		TransferEncoding: transferEncoding,
		Host:             host,
		RequestURI:       target,
		RemoteAddr:       "",
		TLS:              tlsState,
	}
	if remoteAddr != nil {
		req.RemoteAddr = remoteAddr.String()
	}
	return req, nil
}

func nativeHTTP1ReadHeaderBlock(br *bufio.Reader, maxBytes int) (http.Header, error) {
	return nativeHTTP1ReadHeaderBlockKind(br, maxBytes, 0, "upstream response")
}

func nativeHTTP1ReadRequestHeaderBlock(br *bufio.Reader, maxBytes int, maxFields int) (http.Header, error) {
	return nativeHTTP1ReadHeaderBlockKind(br, maxBytes, maxFields, "request")
}

func nativeHTTP1ReadHeaderBlockKind(br *bufio.Reader, maxBytes int, maxFields int, kind string) (http.Header, error) {
	header := make(http.Header)
	used := 0
	fields := 0
	for {
		line, err := nativeHTTP1ReadLineBytesLimited(br, maxBytes-used)
		if err != nil {
			return nil, err
		}
		used += len(line)
		trimmed, err := nativeHTTP1TrimCRLFLineBytes(line)
		if err != nil {
			return nil, err
		}
		if len(trimmed) == 0 {
			return header, nil
		}
		if trimmed[0] == ' ' || trimmed[0] == '\t' {
			return nil, fmt.Errorf("%s folded headers are not supported", kind)
		}
		idx := bytes.IndexByte(trimmed, ':')
		if idx <= 0 {
			return nil, fmt.Errorf("invalid %s header line %q", kind, string(trimmed))
		}
		nameRaw := trimmed[:idx]
		valueRaw := trimmed[idx+1:]
		if kind == "request" {
			valueRaw = bytes.Trim(valueRaw, " \t")
		} else {
			// Upstream responses and trailers: a proxy removes whitespace
			// before the colon (RFC 9112 section 5.1).
			nameRaw = bytes.TrimSpace(nameRaw)
			valueRaw = textproto.TrimBytes(valueRaw)
		}
		name := http.CanonicalHeaderKey(string(nameRaw))
		value := string(valueRaw)
		if !nativeHTTP1SafeHeaderName(name) || !nativeHTTP1SafeHeaderValue(value) {
			return nil, fmt.Errorf("invalid %s header %q", kind, name)
		}
		if maxFields > 0 && !nativeHTTP1RequestHeaderLineFree(header, name) {
			fields++
			if fields > maxFields {
				return nil, errNativeHTTP1HeaderFieldsTooMany
			}
		}
		nativeHTTP1AppendHeaderValue(header, name, value)
	}
}

// nativeHTTP1RequestHeaderLineFree reports whether a request header line does
// not count toward server.max_header_count: the first Host line and the first
// Transfer-Encoding line, which nativeHTTP1BuildRequest moves out of
// http.Request.Header. Every other line counts, including repeated Host,
// Transfer-Encoding and Content-Length lines, so the lines that the request
// later drops or merges stay bounded too.
func nativeHTTP1RequestHeaderLineFree(header http.Header, name string) bool {
	if name != "Host" && name != "Transfer-Encoding" {
		return false
	}
	_, seen := header[name]
	return !seen
}

func nativeHTTP1AppendHeaderValue(header http.Header, name string, value string) {
	if values, ok := header[name]; ok {
		header[name] = append(values, value)
		return
	}
	header[name] = []string{value}
}

func nativeHTTP1ReadLineLimited(br *bufio.Reader, limit int) (string, error) {
	line, err := nativeHTTP1ReadLineBytesLimited(br, limit)
	if err != nil {
		return "", err
	}
	return string(line), nil
}

func nativeHTTP1ReadLineBytesLimited(br *bufio.Reader, limit int) ([]byte, error) {
	if limit <= 0 {
		return nil, errNativeHTTP1HeadersTooLarge
	}
	part, err := br.ReadSlice('\n')
	if len(part) > limit {
		return nil, errNativeHTTP1HeadersTooLarge
	}
	if err == nil {
		if !bytes.HasSuffix(part, nativeHTTP1CRLFBytes) {
			return nil, fmt.Errorf("HTTP/1 line missing CRLF terminator")
		}
		return part, nil
	}
	if err != bufio.ErrBufferFull {
		return nil, err
	}
	var out bytes.Buffer
	out.Write(part)
	for {
		part, err = br.ReadSlice('\n')
		out.Write(part)
		if out.Len() > limit {
			return nil, errNativeHTTP1HeadersTooLarge
		}
		if err == nil {
			line := out.Bytes()
			if !bytes.HasSuffix(line, nativeHTTP1CRLFBytes) {
				return nil, fmt.Errorf("HTTP/1 line missing CRLF terminator")
			}
			return line, nil
		}
		if err != bufio.ErrBufferFull {
			return nil, err
		}
	}
}

func nativeHTTP1TrimCRLFLineBytes(line []byte) ([]byte, error) {
	if !bytes.HasSuffix(line, nativeHTTP1CRLFBytes) {
		return nil, fmt.Errorf("HTTP/1 line missing CRLF terminator")
	}
	return line[:len(line)-len(nativeHTTP1CRLFBytes)], nil
}

// nativeHTTP1ContentLengthReader reads a body framed by Content-Length. The
// peer closing before the declared length is io.ErrUnexpectedEOF, not the end
// of the body, as for nativeHTTP1ChunkedReader and net/http.
type nativeHTTP1ContentLengthReader struct {
	br        *bufio.Reader
	remaining int64
}

func (r *nativeHTTP1ContentLengthReader) Read(p []byte) (int, error) {
	if r == nil || r.br == nil || r.remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	n, err := r.br.Read(p)
	r.remaining -= int64(n)
	if err == io.EOF && r.remaining > 0 {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

type nativeHTTP1ChunkedReader struct {
	br             *bufio.Reader
	trailer        http.Header
	chunkRemaining int64
	needCRLF       bool
	done           bool
}

func (r *nativeHTTP1ChunkedReader) Read(p []byte) (int, error) {
	if r == nil || r.br == nil || r.done {
		return 0, io.EOF
	}
	for r.chunkRemaining == 0 {
		if r.needCRLF {
			if err := nativeHTTP1ReadExactCRLF(r.br); err != nil {
				return 0, err
			}
			r.needCRLF = false
		}
		size, err := r.readChunkSize()
		if err != nil {
			return 0, err
		}
		if size == 0 {
			trailer, err := nativeHTTP1ReadHeaderBlock(r.br, nativeHTTP1MaxTrailerBytes)
			if err != nil {
				if err == io.EOF {
					err = io.ErrUnexpectedEOF
				}
				return 0, err
			}
			for name, values := range trailer {
				for _, value := range values {
					r.trailer.Add(name, value)
				}
			}
			r.done = true
			return 0, io.EOF
		}
		r.chunkRemaining = size
	}
	if int64(len(p)) > r.chunkRemaining {
		p = p[:r.chunkRemaining]
	}
	n, err := r.br.Read(p)
	r.chunkRemaining -= int64(n)
	if err == io.EOF && r.chunkRemaining > 0 {
		err = io.ErrUnexpectedEOF
	}
	if r.chunkRemaining == 0 {
		r.needCRLF = true
	}
	return n, err
}

func (r *nativeHTTP1ChunkedReader) readChunkSize() (int64, error) {
	line, err := nativeHTTP1ReadLineBytesLimited(r.br, nativeHTTP1MaxChunkLineBytes)
	if err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return 0, err
	}
	line, err = nativeHTTP1TrimCRLFLineBytes(line)
	if err != nil {
		return 0, err
	}
	if bytes.IndexAny(line, "\r\n\x00") >= 0 {
		return 0, fmt.Errorf("invalid upstream chunk size line")
	}
	if idx := bytes.IndexByte(line, ';'); idx >= 0 {
		line = line[:idx]
	}
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return 0, fmt.Errorf("empty upstream chunk size")
	}
	size, err := strconv.ParseInt(string(line), 16, 64)
	if err != nil || size < 0 {
		return 0, fmt.Errorf("invalid upstream chunk size %q", line)
	}
	return size, nil
}

func nativeHTTP1ReadExactCRLF(r *bufio.Reader) error {
	cr, err := r.ReadByte()
	if err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return err
	}
	lf, err := r.ReadByte()
	if err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return err
	}
	if cr != '\r' || lf != '\n' {
		return fmt.Errorf("invalid upstream chunk terminator")
	}
	return nil
}

func nativeHTTP1SafeToken(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c <= 0x20 || c >= 0x7f || nativeHTTP1TokenSeparatorByte(c) {
			return false
		}
	}
	return true
}

func nativeHTTP1SafeTokenBytes(v []byte) bool {
	if len(v) == 0 {
		return false
	}
	for _, c := range v {
		if c <= 0x20 || c >= 0x7f || nativeHTTP1TokenSeparatorByte(c) {
			return false
		}
	}
	return true
}

func nativeHTTP1TokenSeparatorByte(c byte) bool {
	switch c {
	case '(', ')', '<', '>', '@', ',', ';', ':', '\\', '"', '/', '[', ']', '?', '=', '{', '}':
		return true
	default:
		return false
	}
}

func nativeHTTP1SafeHeaderName(name string) bool {
	return proxyRouteHeaderNamePattern.MatchString(name)
}

func nativeHTTP1SafeHeaderValue(value string) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c == '\t' {
			continue
		}
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

func nativeHTTP1ValidateRequestTarget(target string, method string) error {
	if target == "" {
		return fmt.Errorf("empty HTTP/1 request target")
	}
	for i := 0; i < len(target); i++ {
		c := target[i]
		if c <= 0x20 || c == 0x7f || c >= 0x80 {
			return fmt.Errorf("invalid HTTP/1 request target")
		}
	}
	switch {
	case target == "*":
		return nil
	case strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://"):
		u, err := url.Parse(target)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("invalid HTTP/1 absolute-form target")
		}
		return nil
	case strings.HasPrefix(target, "/"):
		if _, err := url.ParseRequestURI(target); err != nil {
			return fmt.Errorf("invalid HTTP/1 origin-form target")
		}
		return nil
	default:
		if method != http.MethodConnect {
			return fmt.Errorf("HTTP/1 authority-form target is only valid for CONNECT")
		}
		if strings.ContainsAny(target, "/?#") {
			return fmt.Errorf("invalid HTTP/1 authority-form target")
		}
		if _, _, err := net.SplitHostPort(target); err == nil {
			return nil
		}
		if strings.Count(target, ":") > 1 {
			return fmt.Errorf("invalid HTTP/1 authority-form target")
		}
		return nil
	}
}

func nativeHTTP1RequestURL(target string, method string) (*url.URL, error) {
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		return url.Parse(target)
	}
	if target == "*" {
		return &url.URL{Path: "*"}, nil
	}
	if method == http.MethodConnect && !strings.HasPrefix(target, "/") {
		return &url.URL{Host: target}, nil
	}
	return url.ParseRequestURI(target)
}

// ValidRequestHost checks the length and characters of a Host or :authority.
// Reject '%' because the handling of escapes varies across the server.
func ValidRequestHost(host string) bool {
	return len(host) <= maxRequestHostBytes && httpguts.ValidHostHeader(host) && !strings.Contains(host, "%")
}

func nativeHTTP1ResolveRequestHost(header http.Header, target string, method string, minor int) (string, error) {
	values := header.Values("Host")
	targetHost := ""
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		u, err := url.Parse(target)
		if err != nil {
			return "", err
		}
		targetHost = u.Host
	} else if method == http.MethodConnect && !strings.HasPrefix(target, "/") {
		targetHost = target
	}
	if targetHost != "" && !ValidRequestHost(targetHost) {
		return "", fmt.Errorf("invalid HTTP/1 request target host")
	}
	if len(values) == 0 {
		if targetHost != "" {
			return targetHost, nil
		}
		if minor >= 1 {
			return "", fmt.Errorf("HTTP/1.1 request missing Host header")
		}
		return "", nil
	}
	host := values[0]
	if host == "" || !ValidRequestHost(host) {
		return "", fmt.Errorf("invalid HTTP/1 Host header")
	}
	for _, value := range values[1:] {
		if value != host {
			return "", fmt.Errorf("conflicting HTTP/1 Host headers")
		}
	}
	if targetHost != "" && !strings.EqualFold(host, targetHost) {
		return "", fmt.Errorf("HTTP/1 Host header conflicts with request target")
	}
	return host, nil
}

func nativeHTTP1NormalizeContentLength(header http.Header) (int64, bool, error) {
	values := header.Values("Content-Length")
	if len(values) == 0 {
		return -1, false, nil
	}
	var length int64 = -1
	for _, raw := range values {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.ContainsAny(raw, "+-") {
			return 0, true, fmt.Errorf("invalid HTTP/1 Content-Length")
		}
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 0 {
			return 0, true, fmt.Errorf("invalid HTTP/1 Content-Length")
		}
		if length >= 0 && parsed != length {
			return 0, true, fmt.Errorf("conflicting HTTP/1 Content-Length headers")
		}
		length = parsed
	}
	header.Del("Content-Length")
	header.Set("Content-Length", strconv.FormatInt(length, 10))
	return length, true, nil
}

func nativeHTTP1NormalizeTransferEncoding(header http.Header) ([]string, error) {
	values := header.Values("Transfer-Encoding")
	if len(values) == 0 {
		return nil, nil
	}
	var codings []string
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			coding := strings.ToLower(strings.TrimSpace(part))
			if coding == "" {
				return nil, fmt.Errorf("invalid HTTP/1 Transfer-Encoding")
			}
			codings = append(codings, coding)
		}
	}
	if len(codings) != 1 || codings[0] != "chunked" {
		return nil, fmt.Errorf("unsupported HTTP/1 Transfer-Encoding")
	}
	header.Del("Transfer-Encoding")
	return []string{"chunked"}, nil
}
