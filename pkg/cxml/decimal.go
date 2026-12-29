package cxml

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"
)

// ErrAmountOverflow indicates arithmetic overflow in exact int64 monetary calculations.
var ErrAmountOverflow = errors.New("ERR_AMOUNT_OVERFLOW")

// RoundingMode controls deterministic half-way rounding for qty * unitPrice calculations.
type RoundingMode string

const (
	RoundingHalfUp   RoundingMode = "half_up"
	RoundingHalfEven RoundingMode = "half_even"
)

// ParseRoundingMode normalizes rounding mode strings, defaulting to half_up.
func ParseRoundingMode(raw string) RoundingMode {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "half_even", "bankers", "round_half_even":
		return RoundingHalfEven
	default:
		return RoundingHalfUp
	}
}

// CurrencyScale returns the ISO 4217 minor-unit decimal exponent (0, 2, 3, or 4).
func CurrencyScale(currency string) int {
	switch strings.ToUpper(strings.TrimSpace(currency)) {
	case "BIF", "CLP", "DJF", "GNF", "ISK", "JPY", "KMF", "KRW", "PYG", "RWF", "UGX", "UYI", "VND", "VUV", "XAF", "XOF", "XPF":
		return 0
	case "BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND":
		return 3
	case "CLF", "UYW":
		return 4
	default:
		return 2
	}
}

// ParseScaledInt parses a decimal string (commas stripped only if valid grouping? no—strict ASCII decimal)
// into a fixed-point int64 scaled by 10^scale, rejecting floats and excessive precision loss silently?
// If fractional digits exceed scale, rounds half-up? No—for exact parsing of quantities (scale=4)
// and money (scale=currencyScale), up to scale fractional digits are exact; if more digits appear
// in money/qty, ParseDecimalExact rejects or rounds? Let's allow exact parsing up to 4 fractional digits
// for e4, and for money allow trailing zeros beyond scale (e.g. "12.5000" USD -> 1250) while rejecting
// non-zero sub-minor digits unless ParseMoneyMinorRounded is used.
func ParseScaledInt(raw string, scale int) (int64, error) {
	if scale < 0 || scale > 18 {
		return 0, fmt.Errorf("invalid scale %d (must be between 0 and 18)", scale)
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("empty decimal string")
	}
	neg := false
	if s[0] == '-' {
		neg = true
		s = s[1:]
	} else if s[0] == '+' {
		s = s[1:]
	}
	if s == "" {
		return 0, fmt.Errorf("invalid decimal %q", raw)
	}

	// Reject exponential notation or whitespace inside number.
	if strings.ContainsAny(s, "eE \t\r\n") {
		return 0, fmt.Errorf("unsupported decimal format %q", raw)
	}

	dotIdx := strings.IndexByte(s, '.')
	var intPart, fracPart string
	if dotIdx < 0 {
		intPart = s
	} else {
		if strings.IndexByte(s[dotIdx+1:], '.') >= 0 {
			return 0, fmt.Errorf("multiple decimal points in %q", raw)
		}
		intPart = s[:dotIdx]
		fracPart = s[dotIdx+1:]
	}
	if intPart == "" && fracPart == "" {
		return 0, fmt.Errorf("invalid decimal %q", raw)
	}
	if intPart != "" && !isDecDigits(intPart) {
		return 0, fmt.Errorf("non-digit in integer part %q", raw)
	}
	if fracPart != "" && !isDecDigits(fracPart) {
		return 0, fmt.Errorf("non-digit in fractional part %q", raw)
	}

	if len(fracPart) > scale {
		// Allow trailing zeros beyond scale (e.g., "10.5000" for USD scale 2).
		extra := fracPart[scale:]
		for i := 0; i < len(extra); i++ {
			if extra[i] != '0' {
				return 0, fmt.Errorf("precision exceeds %d decimal places in %q", scale, raw)
			}
		}
		fracPart = fracPart[:scale]
	}
	for len(fracPart) < scale {
		fracPart += "0"
	}

	var val int64
	const maxDiv10 = math.MaxInt64 / 10
	maxLast := int64(7)
	if neg {
		maxLast = 8
	}
	digitsLen := len(intPart) + len(fracPart)
	pos := 0
	for i := 0; i < len(intPart); i++ {
		d := int64(intPart[i] - '0')
		pos++
		limit := int64(7)
		if neg && pos == digitsLen {
			limit = maxLast
		}
		if val > maxDiv10 || (val == maxDiv10 && d > limit) {
			return 0, fmt.Errorf("decimal overflow in %q", raw)
		}
		if neg && pos == digitsLen && val == maxDiv10 && d == 8 {
			return math.MinInt64, nil
		}
		val = val*10 + d
	}
	for i := 0; i < len(fracPart); i++ {
		d := int64(fracPart[i] - '0')
		pos++
		limit := int64(7)
		if neg && pos == digitsLen {
			limit = maxLast
		}
		if val > maxDiv10 || (val == maxDiv10 && d > limit) {
			return 0, fmt.Errorf("decimal overflow in %q", raw)
		}
		if neg && pos == digitsLen && val == maxDiv10 && d == 8 {
			return math.MinInt64, nil
		}
		val = val*10 + d
	}
	if neg {
		val = -val
	}
	return val, nil
}

// ParseDecimalE4 parses a decimal string into 10^-4 fixed-point int64 (e.g. "2.5" -> 25000).
func ParseDecimalE4(raw string) (int64, error) {
	return ParseScaledInt(raw, 4)
}

// ParseDecimalE8 parses a decimal string into 10^-8 fixed-point int64 (supporting cXML r8 unit prices).
func ParseDecimalE8(raw string) (int64, error) {
	return ParseScaledInt(raw, 8)
}

// ParseUnitPriceFlexible parses a cXML UnitPrice string using scale=4 when precision fits in 4 decimals
// (supporting magnitudes up to 9e14) or scale=8 when 5..8 non-zero fractional digits are present.
func ParseUnitPriceFlexible(raw string) (priceE4, priceE8 int64, display string, priceScale int, err error) {
	s := strings.TrimSpace(raw)
	if dot := strings.IndexByte(s, '.'); dot >= 0 {
		frac := s[dot+1:]
		for i := 4; i < len(frac); i++ {
			if frac[i] >= '1' && frac[i] <= '9' {
				e8, pErr := ParseScaledInt(raw, 8)
				if pErr != nil {
					return 0, 0, "", 8, pErr
				}
				return e8 / 10000, e8, FormatE8OrE4(e8), 8, nil
			}
		}
	}
	e4, pErr := ParseScaledInt(raw, 4)
	if pErr != nil {
		return 0, 0, "", 4, pErr
	}
	var e8 int64
	if e4 <= math.MaxInt64/10000 && e4 >= math.MinInt64/10000 {
		e8 = e4 * 10000
	}
	return e4, e8, FormatE4(e4), 4, nil
}

// FormatE8OrE4 formats a 10^-8 fixed-point int64 as 4 decimals when divisible by 10^4 (matching FormatE4),
// or with trimmed trailing zeroes down to 4 decimals when finer precision is present.
func FormatE8OrE4(valE8 int64) string {
	if valE8%10000 == 0 {
		return FormatE4(valE8 / 10000)
	}
	s := FormatScaledInt(valE8, 8)
	dot := strings.IndexByte(s, '.')
	if dot < 0 {
		return s + ".0000"
	}
	frac := strings.TrimRight(s[dot+1:], "0")
	for len(frac) < 4 {
		frac += "0"
	}
	return s[:dot] + "." + frac
}

// ParseMoneyMinor parses a cXML monetary string for the given ISO 4217 currency into int64 minor units.
func ParseMoneyMinor(raw, currency string) (int64, error) {
	return ParseScaledInt(raw, CurrencyScale(currency))
}

// FormatScaledInt formats an int64 value scaled by 10^scale as a canonical decimal string.
func FormatScaledInt(val int64, scale int) string {
	if scale <= 0 {
		return fmt.Sprintf("%d", val)
	}
	neg := val < 0
	var abs uint64
	if neg {
		abs = uint64(-val)
	} else {
		abs = uint64(val)
	}
	pow := uint64(1)
	for i := 0; i < scale; i++ {
		pow *= 10
	}
	whole := abs / pow
	frac := abs % pow
	prefix := ""
	if neg {
		prefix = "-"
	}
	return fmt.Sprintf("%s%d.%0*d", prefix, whole, scale, frac)
}

// FormatE4 formats a 10^-4 fixed-point int64 (4 decimal places).
func FormatE4(val int64) string {
	return FormatScaledInt(val, 4)
}

// FormatMinor formats an int64 minor-unit amount for the given currency.
func FormatMinor(val int64, currency string) string {
	return FormatScaledInt(val, CurrencyScale(currency))
}

// AddInt64Checked adds two signed 64-bit integers and returns ErrAmountOverflow on overflow.
func AddInt64Checked(a, b int64) (int64, error) {
	if (b > 0 && a > math.MaxInt64-b) || (b < 0 && a < math.MinInt64-b) {
		return 0, fmt.Errorf("%w: int64 addition overflow", ErrAmountOverflow)
	}
	return a + b, nil
}

// SubInt64Checked subtracts b from a and returns ErrAmountOverflow on overflow.
func SubInt64Checked(a, b int64) (int64, error) {
	if (b < 0 && a > math.MaxInt64+b) || (b > 0 && a < math.MinInt64+b) {
		return 0, fmt.Errorf("%w: int64 subtraction overflow", ErrAmountOverflow)
	}
	return a - b, nil
}

// MultiplyQtyPriceMinor computes exact rounded minor units for qtyE4 (10^-4) * unitPriceE4 (10^-4)
// scaled to 10^scale (0..4), avoiding any floating-point arithmetic. If the result overflows int64,
// it saturates rather than wrapping; callers should prefer MultiplyQtyPriceMinorChecked.
func MultiplyQtyPriceMinor(qtyE4, unitPriceE4 int64, scale int, mode RoundingMode) int64 {
	v, err := MultiplyQtyPriceMinorChecked(qtyE4, unitPriceE4, scale, mode)
	if err != nil {
		if (qtyE4 < 0) != (unitPriceE4 < 0) {
			return math.MinInt64
		}
		return math.MaxInt64
	}
	return v
}

// MultiplyQtyPriceMinorChecked computes exact rounded minor units for qtyE4 (10^-4) * unitPriceE4 (10^-4)
// scaled to 10^scale (0..6), returning ErrAmountOverflow if the signed result does not fit in int64.
func MultiplyQtyPriceMinorChecked(qtyE4, unitPriceE4 int64, scale int, mode RoundingMode) (int64, error) {
	if scale < 0 || scale > 6 {
		return 0, fmt.Errorf("unsupported currency scale %d", scale)
	}
	if qtyE4 == 0 || unitPriceE4 == 0 {
		return 0, nil
	}
	neg := (qtyE4 < 0) != (unitPriceE4 < 0)
	aq := absUint64(qtyE4)
	ap := absUint64(unitPriceE4)

	// Scale factor 10^scale and divisor 10^8.
	powScale := int64(1)
	for i := 0; i < scale; i++ {
		powScale *= 10
	}
	const divisor = int64(100_000_000)

	// Fast path when aq and ap fit safely in int64 after * powScale.
	if aq <= 1_000_000_000 && ap <= 1_000_000_000 && scale <= 4 {
		prod := int64(aq) * int64(ap)
		if prod <= math.MaxInt64/powScale {
			num := prod * powScale
			q := num / divisor
			rem := num % divisor
			q, err := roundRemainderChecked(q, rem, divisor, mode)
			if err == nil {
				if neg {
					return -q, nil
				}
				return q, nil
			}
		}
	}

	// Big-int fallback for arbitrary large quantities/prices.
	bNum := new(big.Int).Mul(new(big.Int).SetUint64(aq), new(big.Int).SetUint64(ap))
	bNum.Mul(bNum, big.NewInt(powScale))
	bDiv := big.NewInt(divisor)
	bQ, bRem := new(big.Int).QuoRem(bNum, bDiv, new(big.Int))
	rem := bRem.Int64()
	twice := rem * 2
	roundUp := false
	switch mode {
	case RoundingHalfEven:
		isOdd := new(big.Int).And(bQ, big.NewInt(1)).Int64() != 0
		if twice > divisor || (twice == divisor && isOdd) {
			roundUp = true
		}
	default:
		if twice >= divisor {
			roundUp = true
		}
	}
	if roundUp {
		bQ.Add(bQ, big.NewInt(1))
	}
	if neg {
		bQ.Neg(bQ)
	}
	if !bQ.IsInt64() {
		return 0, fmt.Errorf("%w: product exceeds int64 minor units", ErrAmountOverflow)
	}
	return bQ.Int64(), nil
}

// MultiplyQtyPriceWithBasisMinorChecked computes exact rounded minor units for:
//
//	(qty * price) / (priceBasisQty * conversionFactor)
//
// where qtyE4, basisQtyE4, and convFactorE4 are scaled by 10^4 and priceScaled is scaled by 10^priceScale (4 or 8).
// Non-positive basisQtyE4 or convFactorE4 default to 1.0000 (10000).
func MultiplyQtyPriceWithBasisMinorChecked(qtyE4, priceScaled int64, priceScale int, basisQtyE4, convFactorE4 int64, scale int, mode RoundingMode) (int64, error) {
	if scale < 0 || scale > 6 {
		return 0, fmt.Errorf("unsupported currency scale %d", scale)
	}
	if priceScale != 4 && priceScale != 8 {
		return 0, fmt.Errorf("unsupported price scale %d", priceScale)
	}
	if qtyE4 == 0 || priceScaled == 0 {
		return 0, nil
	}
	if basisQtyE4 <= 0 {
		basisQtyE4 = 10000
	}
	if convFactorE4 <= 0 {
		convFactorE4 = 10000
	}
	neg := (qtyE4 < 0) != (priceScaled < 0)
	aq := absUint64(qtyE4)
	ap := absUint64(priceScaled)

	powScale := int64(1)
	for i := 0; i < scale; i++ {
		powScale *= 10
	}

	bNum := new(big.Int).Mul(new(big.Int).SetUint64(aq), new(big.Int).SetUint64(ap))
	bNum.Mul(bNum, big.NewInt(powScale))

	bDiv := new(big.Int).Mul(big.NewInt(basisQtyE4), big.NewInt(convFactorE4))
	if priceScale == 8 {
		bDiv.Mul(bDiv, big.NewInt(10000))
	}

	bQ, bRem := new(big.Int).QuoRem(bNum, bDiv, new(big.Int))
	bTwice := new(big.Int).Lsh(bRem, 1)
	cmp := bTwice.Cmp(bDiv)
	roundUp := false
	switch mode {
	case RoundingHalfEven:
		isOdd := new(big.Int).And(bQ, big.NewInt(1)).Int64() != 0
		if cmp > 0 || (cmp == 0 && isOdd) {
			roundUp = true
		}
	default:
		if cmp >= 0 {
			roundUp = true
		}
	}
	if roundUp {
		bQ.Add(bQ, big.NewInt(1))
	}
	if neg {
		bQ.Neg(bQ)
	}
	if !bQ.IsInt64() {
		return 0, fmt.Errorf("%w: product exceeds int64 minor units", ErrAmountOverflow)
	}
	return bQ.Int64(), nil
}

// ComputePercentDiscountMinorChecked computes round(subtotalMinor * pctRateE4 / 1_000_000) cleanly in big.Int.
func ComputePercentDiscountMinorChecked(subtotalMinor, pctRateE4 int64, mode RoundingMode) (int64, error) {
	if subtotalMinor == 0 || pctRateE4 == 0 {
		return 0, nil
	}
	neg := (subtotalMinor < 0) != (pctRateE4 < 0)
	bNum := new(big.Int).Mul(new(big.Int).SetUint64(absUint64(subtotalMinor)), new(big.Int).SetUint64(absUint64(pctRateE4)))
	bDiv := big.NewInt(1_000_000)
	bQ, bRem := new(big.Int).QuoRem(bNum, bDiv, new(big.Int))
	rem := bRem.Int64()
	twice := rem * 2
	roundUp := false
	switch mode {
	case RoundingHalfEven:
		isOdd := new(big.Int).And(bQ, big.NewInt(1)).Int64() != 0
		if twice > 1_000_000 || (twice == 1_000_000 && isOdd) {
			roundUp = true
		}
	default:
		if twice >= 1_000_000 {
			roundUp = true
		}
	}
	if roundUp {
		bQ.Add(bQ, big.NewInt(1))
	}
	if neg {
		bQ.Neg(bQ)
	}
	if !bQ.IsInt64() {
		return 0, fmt.Errorf("%w: percentage discount exceeds int64 minor units", ErrAmountOverflow)
	}
	return bQ.Int64(), nil
}

func roundRemainderChecked(q, rem, divisor int64, mode RoundingMode) (int64, error) {
	twice := rem * 2
	roundUp := false
	switch mode {
	case RoundingHalfEven:
		if twice > divisor || (twice == divisor && q%2 != 0) {
			roundUp = true
		}
	default:
		if twice >= divisor {
			roundUp = true
		}
	}
	if roundUp {
		if q == math.MaxInt64 {
			return 0, fmt.Errorf("%w: rounding overflow", ErrAmountOverflow)
		}
		return q + 1, nil
	}
	return q, nil
}

func absUint64(v int64) uint64 {
	if v < 0 {
		return uint64(-v)
	}
	return uint64(v)
}
