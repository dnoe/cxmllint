package cxml

import (
	"fmt"
	"math/big"
	"strings"
)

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

// CurrencyScale returns the ISO 4217 minor-unit decimal exponent (0, 2, or 3).
func CurrencyScale(currency string) int {
	switch strings.ToUpper(strings.TrimSpace(currency)) {
	case "BIF", "CLP", "DJF", "GNF", "ISK", "JPY", "KMF", "KRW", "PYG", "RWF", "UGX", "VND", "VUV", "XAF", "XOF", "XPF":
		return 0
	case "BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND":
		return 3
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
	const maxDiv10 = (1<<63 - 1) / 10
	for i := 0; i < len(intPart); i++ {
		d := int64(intPart[i] - '0')
		if val > maxDiv10 || (val == maxDiv10 && d > 7) {
			return 0, fmt.Errorf("decimal overflow in %q", raw)
		}
		val = val*10 + d
	}
	for i := 0; i < len(fracPart); i++ {
		d := int64(fracPart[i] - '0')
		if val > maxDiv10 || (val == maxDiv10 && d > 7) {
			return 0, fmt.Errorf("decimal overflow in %q", raw)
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

// MultiplyQtyPriceMinor computes exact rounded minor units for qtyE4 (10^-4) * unitPriceE4 (10^-4)
// scaled to 10^scale (0, 2, or 3), avoiding any floating-point arithmetic.
func MultiplyQtyPriceMinor(qtyE4, unitPriceE4 int64, scale int, mode RoundingMode) int64 {
	if qtyE4 == 0 || unitPriceE4 == 0 {
		return 0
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
	if aq <= 1_000_000_000 && ap <= 1_000_000_000 && scale <= 3 {
		prod := int64(aq) * int64(ap)
		// prod <= 10^18, powScale <= 1000 -> check prod <= MaxInt64 / powScale
		if prod <= (1<<63-1)/powScale {
			num := prod * powScale
			q := num / divisor
			rem := num % divisor
			q = roundRemainder(q, rem, divisor, mode)
			if neg {
				return -q
			}
			return q
		}
	}

	// Big-int fallback for arbitrary large quantities/prices.
	bNum := new(big.Int).Mul(new(big.Int).SetUint64(aq), new(big.Int).SetUint64(ap))
	bNum.Mul(bNum, big.NewInt(powScale))
	bDiv := big.NewInt(divisor)
	bQ, bRem := new(big.Int).QuoRem(bNum, bDiv, new(big.Int))
	q := bQ.Int64()
	rem := bRem.Int64()
	q = roundRemainder(q, rem, divisor, mode)
	if neg {
		return -q
	}
	return q
}

func roundRemainder(q, rem, divisor int64, mode RoundingMode) int64 {
	twice := rem * 2
	switch mode {
	case RoundingHalfEven:
		if twice > divisor || (twice == divisor && q%2 != 0) {
			return q + 1
		}
	default:
		if twice >= divisor {
			return q + 1
		}
	}
	return q
}

func absUint64(v int64) uint64 {
	if v < 0 {
		return uint64(-v)
	}
	return uint64(v)
}
