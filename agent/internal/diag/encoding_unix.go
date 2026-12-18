//go:build !windows

package diag

// decodeOEMBytes is a no-op on non-Windows: shells emit UTF-8 there.
func decodeOEMBytes(raw []byte) string {
	return string(raw)
}
