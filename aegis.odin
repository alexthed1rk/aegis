/*
`AEGIS-128X` and `AEGIS-256X` AEAD algorithms.

Where AEAD stands for Authenticated Encryption with Additional Data.

See:
- [[ https://www.rfc-editor.org/rfc/rfc10032 ]]
*/
package aegis

import "core:crypto"

// KEY_SIZE_128 is the AEGIS-128X key size in bytes.
KEY_SIZE_128 :: 16
// KEY_SIZE_256 is the AEGIS-256X key size in bytes.
KEY_SIZE_256 :: 32
// IV_SIZE_128 is the AEGIS-128X IV size in bytes.
IV_SIZE_128 :: 16
// IV_SIZE_256 is the AEGIS-256X IV size in bytes.
IV_SIZE_256  :: 32
// TAG_SIZE_128 is the AEGIS-256X 128-bit tag size in bytes.
TAG_SIZE_128 :: 16
// TAG_SIZE_256 is the AEGIS-256X 256-bit tag size in bytes.
TAG_SIZE_256 :: 32

@(private)
_RATE_128X2 :: 64

@(private)
_RATE_128X4 :: 128

@(private)
_RATE_256X4 :: 64

@(private)
_RATE_256X2 :: 32

@(private, rodata)
_C0 := [16]byte{
	0x00, 0x01, 0x01, 0x02, 0x03, 0x05, 0x08, 0x0d,
	0x15, 0x22, 0x37, 0x59, 0x90, 0xe9, 0x79, 0x62,
}

@(private, rodata)
_C1 := [16]byte {
	0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2, 0x2f, 0xf1,
	0x20, 0x11, 0x31, 0x42, 0x73, 0xb5, 0x28, 0xdd,
}

// Context is a keyed AEGIS-256X instance.
Context :: struct {
	_key:            [KEY_SIZE_256]byte,
	_key_len:        int,
	_is_initialized: bool,
}

@(private)
_validate_common_slice_sizes :: proc (ctx: ^Context, tag, iv, aad, text: []byte) {
	switch len(tag) {
	case TAG_SIZE_128, TAG_SIZE_256:
	case:
		panic("crypto/aegis: invalid tag size")
	}

	iv_ok: bool
	switch ctx._key_len {
	case KEY_SIZE_128:
		iv_ok = len(iv) == IV_SIZE_128
	case KEY_SIZE_256:
		iv_ok = len(iv) == IV_SIZE_256
	}
	ensure(iv_ok,"crypto/aegis: invalid IV size")

	#assert(size_of(int) == 8 || size_of(int) <= 4)
	// As A_MAX and P_MAX are both defined to be 2^61 - 1 bytes, and
	// the maximum length of a slice is bound by `size_of(int)`, where
	// `int` is register sized, there is no need to check AAD/text
	// lengths.
}

init :: proc(ctx: ^Context, key: []byte) {
	switch len(key) {
	case KEY_SIZE_128, KEY_SIZE_256:
	case:
		panic("crypto/aegis: invalid key size")
	}

	copy(ctx._key[:], key)
	ctx._key_len = len(key)
	ctx._is_initialized = true
}

// reset sanitizes the Context.  The Context must be
// re-initialized to be used again.
reset :: proc "contextless" (ctx: ^Context) {
	crypto.zero_explicit(&ctx._key, len(ctx._key))
	ctx._key_len = 0
	ctx._is_initialized = false
}
