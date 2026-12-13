package center

import (
	"fmt"
	"strings"
)

// maxLineDiffEdits bounds the line diff, whose trace takes memory in
// proportion to the square of the edits: about 32 MiB at this limit. Beyond
// it, such as after a mode switch of a large rule set, the diff lists every
// old line and then every new one.
const maxLineDiffEdits = 2000

const lineDiffContext = 3

type lineDiffOp struct {
	kind byte // ' ', '-' or '+'
	text string
}

// unifiedLineDiff returns a unified diff of two texts, or "" when they are
// equal.
func unifiedLineDiff(a, b, aName, bName string) string {
	if a == b {
		return ""
	}
	al, bl := splitDiffLines(a), splitDiffLines(b)
	ops, ok := myersLineDiff(al, bl, maxLineDiffEdits)
	if !ok {
		ops = make([]lineDiffOp, 0, len(al)+len(bl))
		for _, l := range al {
			ops = append(ops, lineDiffOp{'-', l})
		}
		for _, l := range bl {
			ops = append(ops, lineDiffOp{'+', l})
		}
	}
	var b2 strings.Builder
	fmt.Fprintf(&b2, "--- %s\n+++ %s\n", aName, bName)
	writeDiffHunks(&b2, ops)
	return b2.String()
}

func splitDiffLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

// myersLineDiff is Myers' O(ND) difference algorithm. It gives up when the
// texts need more than maxD edits.
func myersLineDiff(a, b []string, maxD int) ([]lineDiffOp, bool) {
	n, m := len(a), len(b)
	limit := n + m
	offset := limit + 1
	v := make([]int, 2*limit+3)
	var trace [][]int
	final := -1
	for d := 0; d <= limit && final < 0; d++ {
		if d > maxD {
			return nil, false
		}
		snapshot := make([]int, 2*d+3)
		copy(snapshot, v[offset-d-1:offset+d+2])
		trace = append(trace, snapshot)
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || (k != d && v[offset+k-1] < v[offset+k+1]) {
				x = v[offset+k+1]
			} else {
				x = v[offset+k-1] + 1
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x++
				y++
			}
			v[offset+k] = x
			if x >= n && y >= m {
				final = d
				break
			}
		}
	}

	var rev []lineDiffOp
	x, y := n, m
	for d := final; d >= 0; d-- {
		snap := trace[d]
		at := func(k int) int { return snap[k+d+1] }
		k := x - y
		var prevK int
		if k == -d || (k != d && at(k-1) < at(k+1)) {
			prevK = k + 1
		} else {
			prevK = k - 1
		}
		prevX := 0
		if d > 0 {
			prevX = at(prevK)
		}
		prevY := prevX - prevK
		if d == 0 {
			prevX, prevY = 0, 0
		}
		for x > prevX && y > prevY {
			rev = append(rev, lineDiffOp{' ', a[x-1]})
			x--
			y--
		}
		if d > 0 {
			if x == prevX {
				rev = append(rev, lineDiffOp{'+', b[y-1]})
			} else {
				rev = append(rev, lineDiffOp{'-', a[x-1]})
			}
			x, y = prevX, prevY
		}
	}
	ops := make([]lineDiffOp, len(rev))
	for i := range rev {
		ops[i] = rev[len(rev)-1-i]
	}
	return ops, true
}

func writeDiffHunks(w *strings.Builder, ops []lineDiffOp) {
	// Line numbers of each op in the old and new text, counted from 1.
	aLine, bLine := make([]int, len(ops)), make([]int, len(ops))
	ai, bi := 1, 1
	for i, op := range ops {
		aLine[i], bLine[i] = ai, bi
		if op.kind != '+' {
			ai++
		}
		if op.kind != '-' {
			bi++
		}
	}
	for i := 0; i < len(ops); {
		if ops[i].kind == ' ' {
			i++
			continue
		}
		start := max(0, i-lineDiffContext)
		end := i
		for j := i; j < len(ops); j++ {
			if ops[j].kind != ' ' {
				end = j
				continue
			}
			if j-end > 2*lineDiffContext {
				break
			}
		}
		stop := min(len(ops), end+lineDiffContext+1)
		aCount, bCount := 0, 0
		for _, op := range ops[start:stop] {
			if op.kind != '+' {
				aCount++
			}
			if op.kind != '-' {
				bCount++
			}
		}
		fmt.Fprintf(w, "@@ -%d,%d +%d,%d @@\n", aLine[start], aCount, bLine[start], bCount)
		for _, op := range ops[start:stop] {
			w.WriteByte(op.kind)
			w.WriteString(op.text)
			w.WriteByte('\n')
		}
		i = stop
	}
}
