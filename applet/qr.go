package applet

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Pure-Go ISO/IEC 18004 QR Code encoder for Byte mode, Error Correction Level L,
// Versions 1..6 (up to 134 bytes). Zero third-party dependencies.

type qrVersionSpec struct {
	version       int
	size          int
	totalCodeword int
	dataBytes     int
	ecPerBlock    int
	numBlocks     int
	blockData     int
	alignCenters  []int
	remBits       int
}

var qrVersionsL = []qrVersionSpec{
	{version: 1, size: 21, totalCodeword: 26, dataBytes: 19, ecPerBlock: 7, numBlocks: 1, blockData: 19, alignCenters: nil, remBits: 0},
	{version: 2, size: 25, totalCodeword: 44, dataBytes: 34, ecPerBlock: 10, numBlocks: 1, blockData: 34, alignCenters: []int{6, 18}, remBits: 7},
	{version: 3, size: 29, totalCodeword: 70, dataBytes: 55, ecPerBlock: 15, numBlocks: 1, blockData: 55, alignCenters: []int{6, 22}, remBits: 7},
	{version: 4, size: 33, totalCodeword: 100, dataBytes: 80, ecPerBlock: 20, numBlocks: 1, blockData: 80, alignCenters: []int{6, 26}, remBits: 7},
	{version: 5, size: 37, totalCodeword: 134, dataBytes: 108, ecPerBlock: 26, numBlocks: 1, blockData: 108, alignCenters: []int{6, 30}, remBits: 7},
	{version: 6, size: 41, totalCodeword: 172, dataBytes: 136, ecPerBlock: 18, numBlocks: 2, blockData: 68, alignCenters: []int{6, 34}, remBits: 7},
}

// qrMatrix represents an encoded QR symbol where modules[row][col] is true for dark.
type qrMatrix struct {
	version int
	size    int
	mask    int
	modules [][]bool
}

func gfMul(x, y byte) byte {
	var r byte
	for i := 7; i >= 0; i-- {
		if r&0x80 != 0 {
			r = (r << 1) ^ 0x1d // x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
		} else {
			r <<= 1
		}
		if (y>>uint(i))&1 != 0 {
			r ^= x
		}
	}
	return r
}

func rsGeneratorPoly(degree int) []byte {
	gen := make([]byte, degree)
	gen[degree-1] = 1
	var root byte = 1
	for i := 0; i < degree; i++ {
		for j := 0; j < degree; j++ {
			gen[j] = gfMul(gen[j], root)
			if j+1 < degree {
				gen[j] ^= gen[j+1]
			}
		}
		root = gfMul(root, 0x02)
	}
	return gen
}

func rsComputeRemainder(data []byte, ecLen int) []byte {
	gen := rsGeneratorPoly(ecLen)
	rem := make([]byte, ecLen)
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[ecLen-1] = 0
		for i, g := range gen {
			rem[i] ^= gfMul(g, factor)
		}
	}
	return rem
}

func bchFormatBits(ecLevelBits, mask int) int {
	data := (ecLevelBits << 3) | (mask & 0x7)
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	return ((data << 10) | rem) ^ 0x5412
}

func appendBits(dst *[]byte, val, length int) {
	for i := length - 1; i >= 0; i-- {
		*dst = append(*dst, byte((val>>uint(i))&1))
	}
}

func selectQRVersion(dataLen int) (qrVersionSpec, error) {
	if dataLen <= 0 {
		return qrVersionSpec{}, errors.New("QR content is empty")
	}
	// Byte mode header = 4-bit mode (0100) + 8-bit length (for V1..V9).
	for _, spec := range qrVersionsL {
		capBytes := spec.dataBytes - 2
		if dataLen <= capBytes {
			return spec, nil
		}
	}
	return qrVersionSpec{}, fmt.Errorf("QR content too long (%d bytes, max 134 bytes for V1-V6 Level L)", dataLen)
}

func buildDataCodewords(payload []byte, spec qrVersionSpec) []byte {
	bits := make([]byte, 0, spec.dataBytes*8+16)
	appendBits(&bits, 0b0100, 4) // Byte mode indicator
	appendBits(&bits, len(payload), 8)
	for _, b := range payload {
		appendBits(&bits, int(b), 8)
	}
	capBits := spec.dataBytes * 8
	term := capBits - len(bits)
	if term > 4 {
		term = 4
	}
	appendBits(&bits, 0, term)
	for len(bits)%8 != 0 {
		bits = append(bits, 0)
	}
	cw := make([]byte, 0, spec.dataBytes)
	for i := 0; i < len(bits); i += 8 {
		var v byte
		for j := 0; j < 8; j++ {
			v = (v << 1) | bits[i+j]
		}
		cw = append(cw, v)
	}
	padBytes := [2]byte{0xEC, 0x11}
	for i := 0; len(cw) < spec.dataBytes; i++ {
		cw = append(cw, padBytes[i%2])
	}
	return cw
}

func interleaveWithECC(dataCW []byte, spec qrVersionSpec) []byte {
	blocks := make([][]byte, spec.numBlocks)
	ecs := make([][]byte, spec.numBlocks)
	offset := 0
	for i := 0; i < spec.numBlocks; i++ {
		blk := dataCW[offset : offset+spec.blockData]
		offset += spec.blockData
		blocks[i] = blk
		ecs[i] = rsComputeRemainder(blk, spec.ecPerBlock)
	}
	out := make([]byte, 0, spec.totalCodeword)
	for i := 0; i < spec.blockData; i++ {
		for b := 0; b < spec.numBlocks; b++ {
			out = append(out, blocks[b][i])
		}
	}
	for i := 0; i < spec.ecPerBlock; i++ {
		for b := 0; b < spec.numBlocks; b++ {
			out = append(out, ecs[b][i])
		}
	}
	return out
}

func makeBoolGrid(size int) [][]bool {
	g := make([][]bool, size)
	for r := range g {
		g[r] = make([]bool, size)
	}
	return g
}

func setFunc(mod, isFunc [][]bool, row, col int, dark bool) {
	if row < 0 || col < 0 || row >= len(mod) || col >= len(mod) {
		return
	}
	mod[row][col] = dark
	isFunc[row][col] = true
}

func drawFinder(mod, isFunc [][]bool, topRow, leftCol int) {
	for dr := -1; dr <= 7; dr++ {
		for dc := -1; dc <= 7; dc++ {
			r, c := topRow+dr, leftCol+dc
			if r < 0 || c < 0 || r >= len(mod) || c >= len(mod) {
				continue
			}
			inOuter := dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6
			dark := false
			if inOuter {
				if dr == 0 || dr == 6 || dc == 0 || dc == 6 {
					dark = true
				} else if dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4 {
					dark = true
				}
			}
			setFunc(mod, isFunc, r, c, dark)
		}
	}
}

func drawAlignment(mod, isFunc [][]bool, centerRow, centerCol int) {
	for dr := -2; dr <= 2; dr++ {
		for dc := -2; dc <= 2; dc++ {
			dist := dr
			if dist < 0 {
				dist = -dist
			}
			dcAbs := dc
			if dcAbs < 0 {
				dcAbs = -dcAbs
			}
			if dcAbs > dist {
				dist = dcAbs
			}
			setFunc(mod, isFunc, centerRow+dr, centerCol+dc, dist != 1)
		}
	}
}

func drawFormatBits(mod, isFunc [][]bool, mask int) {
	size := len(mod)
	// Level L indicator in ISO/IEC 18004 format string is 0b01.
	bits := bchFormatBits(0b01, mask)
	bit := func(pos int) bool {
		return ((bits >> uint(pos)) & 1) != 0
	}
	// Copy 1 (around top-left finder): MSB bit 14 at (8,0) down to LSB bit 0 at (0,8).
	for i := 0; i <= 5; i++ {
		setFunc(mod, isFunc, i, 8, bit(i))
	}
	setFunc(mod, isFunc, 7, 8, bit(6))
	setFunc(mod, isFunc, 8, 8, bit(7))
	setFunc(mod, isFunc, 8, 7, bit(8))
	for i := 9; i < 15; i++ {
		setFunc(mod, isFunc, 8, 14-i, bit(i))
	}
	// Copy 2 (split between bottom-left and top-right):
	for i := 0; i < 8; i++ {
		setFunc(mod, isFunc, 8, size-1-i, bit(i))
	}
	for i := 8; i < 15; i++ {
		setFunc(mod, isFunc, size-15+i, 8, bit(i))
	}
	// Fixed dark module.
	setFunc(mod, isFunc, size-8, 8, true)
}

func maskBit(mask, row, col int) bool {
	switch mask {
	case 0:
		return (row+col)%2 == 0
	case 1:
		return row%2 == 0
	case 2:
		return col%3 == 0
	case 3:
		return (row+col)%3 == 0
	case 4:
		return (row/2+col/3)%2 == 0
	case 5:
		return (row*col)%2+(row*col)%3 == 0
	case 6:
		return ((row*col)%2+(row*col)%3)%2 == 0
	case 7:
		return ((row+col)%2+(row*col)%3)%2 == 0
	default:
		return false
	}
}

func penaltyScore(mod [][]bool) int {
	n := len(mod)
	score := 0

	// Rule 1: runs of 5+ same color in rows and columns.
	scoreRun := func(get func(i int) bool) {
		runColor := get(0)
		runLen := 1
		for i := 1; i < n; i++ {
			c := get(i)
			if c == runColor {
				runLen++
				if runLen == 5 {
					score += 3
				} else if runLen > 5 {
					score++
				}
			} else {
				runColor = c
				runLen = 1
			}
		}
	}
	for r := 0; r < n; r++ {
		scoreRun(func(c int) bool { return mod[r][c] })
	}
	for c := 0; c < n; c++ {
		scoreRun(func(r int) bool { return mod[r][c] })
	}

	// Rule 2: 2x2 solid blocks.
	for r := 0; r < n-1; r++ {
		for c := 0; c < n-1; c++ {
			v := mod[r][c]
			if mod[r][c+1] == v && mod[r+1][c] == v && mod[r+1][c+1] == v {
				score += 3
			}
		}
	}

	// Rule 3: finder-like 1:1:3:1:1 patterns with 4 light modules on either side.
	p1 := [11]bool{true, false, true, true, true, false, true, false, false, false, false}
	p2 := [11]bool{false, false, false, false, true, false, true, true, true, false, true}
	matchPat := func(get func(i int) bool, start int) bool {
		m1, m2 := true, true
		for k := 0; k < 11; k++ {
			v := get(start + k)
			if v != p1[k] {
				m1 = false
			}
			if v != p2[k] {
				m2 = false
			}
			if !m1 && !m2 {
				return false
			}
		}
		return true
	}
	for r := 0; r < n; r++ {
		for c := 0; c <= n-11; c++ {
			if matchPat(func(i int) bool { return mod[r][i] }, c) {
				score += 40
			}
		}
	}
	for c := 0; c < n; c++ {
		for r := 0; r <= n-11; r++ {
			if matchPat(func(i int) bool { return mod[i][c] }, r) {
				score += 40
			}
		}
	}

	// Rule 4: dark module ratio balance.
	dark := 0
	for r := 0; r < n; r++ {
		for c := 0; c < n; c++ {
			if mod[r][c] {
				dark++
			}
		}
	}
	total := n * n
	k := (absInt(dark*20-total*10) + total - 1) / total
	if k > 0 {
		score += (k - 1) * 10
	}
	return score
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func encodeQR(text string) (qrMatrix, error) {
	payload := []byte(text)
	spec, err := selectQRVersion(len(payload))
	if err != nil {
		return qrMatrix{}, err
	}
	dataCW := buildDataCodewords(payload, spec)
	allCW := interleaveWithECC(dataCW, spec)

	base := makeBoolGrid(spec.size)
	isFunc := makeBoolGrid(spec.size)

	// Timing patterns.
	for i := 0; i < spec.size; i++ {
		setFunc(base, isFunc, 6, i, i%2 == 0)
		setFunc(base, isFunc, i, 6, i%2 == 0)
	}
	// Finders + separators.
	drawFinder(base, isFunc, 0, 0)
	drawFinder(base, isFunc, 0, spec.size-7)
	drawFinder(base, isFunc, spec.size-7, 0)
	// Alignment patterns (skipping finder overlaps).
	numAlign := len(spec.alignCenters)
	for i := 0; i < numAlign; i++ {
		for j := 0; j < numAlign; j++ {
			if (i == 0 && j == 0) || (i == 0 && j == numAlign-1) || (i == numAlign-1 && j == 0) {
				continue
			}
			drawAlignment(base, isFunc, spec.alignCenters[i], spec.alignCenters[j])
		}
	}
	// Reserve format info modules before placing data.
	drawFormatBits(base, isFunc, 0)

	// Place codeword bits in zigzag columns (right to left, skipping vertical timing col 6).
	totalBits := len(allCW) * 8
	bitIdx := 0
	for right := spec.size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		upward := ((right + 1) & 2) == 0
		for vert := 0; vert < spec.size; vert++ {
			row := vert
			if upward {
				row = spec.size - 1 - vert
			}
			for j := 0; j < 2; j++ {
				col := right - j
				if !isFunc[row][col] && bitIdx < totalBits {
					dark := ((allCW[bitIdx>>3] >> uint(7-(bitIdx&7))) & 1) != 0
					base[row][col] = dark
					bitIdx++
				}
			}
		}
	}

	bestMask := 0
	bestScore := 1 << 30
	var best [][]bool
	for mask := 0; mask < 8; mask++ {
		cand := makeBoolGrid(spec.size)
		candFunc := makeBoolGrid(spec.size)
		for r := 0; r < spec.size; r++ {
			copy(cand[r], base[r])
			copy(candFunc[r], isFunc[r])
			for c := 0; c < spec.size; c++ {
				if !candFunc[r][c] && maskBit(mask, r, c) {
					cand[r][c] = !cand[r][c]
				}
			}
		}
		drawFormatBits(cand, candFunc, mask)
		sc := penaltyScore(cand)
		if sc < bestScore {
			bestScore = sc
			bestMask = mask
			best = cand
		}
	}
	return qrMatrix{
		version: spec.version,
		size:    spec.size,
		mask:    bestMask,
		modules: best,
	}, nil
}

// renderQRSVG renders text as an ISO/IEC 18004 QR SVG document (4-module quiet zone).
func renderQRSVG(text string) (string, error) {
	m, err := encodeQR(text)
	if err != nil {
		return "", err
	}
	const border = 4
	vb := m.size + border*2
	var pathBuf strings.Builder
	for r := 0; r < m.size; r++ {
		for c := 0; c < m.size; c++ {
			if m.modules[r][c] {
				fmt.Fprintf(&pathBuf, "M%d,%dh1v1h-1z", c+border, r+border)
			}
		}
	}
	var svg bytes.Buffer
	fmt.Fprintf(&svg, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges" role="img" aria-label="Tailscale Login QR">`, vb, vb)
	fmt.Fprintf(&svg, `<rect width="%d" height="%d" fill="#ffffff"/>`, vb, vb)
	fmt.Fprintf(&svg, `<path d="%s" fill="#111214"/>`, pathBuf.String())
	svg.WriteString(`</svg>`)
	return svg.String(), nil
}

// qrDataURI returns a CSP-safe data:image/svg+xml;base64,... URI for text.
func qrDataURI(text string) (string, error) {
	svg, err := renderQRSVG(text)
	if err != nil {
		return "", err
	}
	return "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(svg)), nil
}
