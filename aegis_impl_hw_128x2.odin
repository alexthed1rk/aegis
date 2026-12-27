#+build amd64
package aegis

import "core:bytes"
import "core:crypto"
import "core:encoding/endian"
import "core:simd/x86"
import "core:sys/info"

is_hardware_accelerated_128x2 :: proc "contextless" () -> bool {
	req_features :: info.CPU_Features{
		.sse2,
		.avx,
		.avx2,
		.vaes,
	}
	return info.cpu_features() >= req_features
}

@(private="file")
State_HW_128X2 :: struct {
	s0: x86.__m256i,
	s1: x86.__m256i,
	s2: x86.__m256i,
	s3: x86.__m256i,
	s4: x86.__m256i,
	s5: x86.__m256i,
	s6: x86.__m256i,
	s7: x86.__m256i,
}

TARGET_FEATURES_128X2 :: "sse2,avx,avx2,vaes"

@(private="file", enable_target_feature=TARGET_FEATURES_128X2)
init_hw_128x2 :: proc "contextless" (ctx: ^Context, st: ^State_HW_128X2, iv: []byte) {
	k0_v := x86._mm256_broadcastsi128_si256(x86._mm_loadu_si128((^x86.__m128i)(&ctx._key[0])))
	n0_v := x86._mm256_broadcastsi128_si256(x86._mm_loadu_si128((^x86.__m128i)(&iv[0])))

	st.s0 = x86._mm256_xor_si256(k0_v, n0_v)
	st.s1 = x86._mm256_broadcastsi128_si256(x86._mm_loadu_si128((^x86.__m128i)(&_C1[0])))
	st.s2 = x86._mm256_broadcastsi128_si256(x86._mm_loadu_si128((^x86.__m128i)(&_C0[0])))
	st.s3 = st.s1
	st.s4 = st.s0
	st.s5 = x86._mm256_xor_si256(st.s2, k0_v)
	st.s6 = x86._mm256_xor_si256(st.s1, k0_v)
	st.s7 = st.s5

	ctx_ := x86._mm256_set_epi64x(0, 0x0101, 0, 0x0100)
	for _ in 0 ..< 10 {
		st.s3 = x86._mm256_xor_si256(st.s3, ctx_)
		st.s7 = x86._mm256_xor_si256(st.s7, ctx_)
		update_hw_128x2(st, n0_v, k0_v)
	}
}

@(private="file", enable_target_feature=TARGET_FEATURES_128X2)
update_hw_128x2 :: #force_inline proc "contextless" (st: ^State_HW_128X2, m0, m1: x86.__m256i) {
	s0_ := x86._mm256_aesenc_epi128(st.s7, x86._mm256_xor_si256(st.s0, m0))
	s1_ := x86._mm256_aesenc_epi128(st.s0, st.s1)
	s2_ := x86._mm256_aesenc_epi128(st.s1, st.s2)
	s3_ := x86._mm256_aesenc_epi128(st.s2, st.s3)
	s4_ := x86._mm256_aesenc_epi128(st.s3, x86._mm256_xor_si256(st.s4, m1))
	s5_ := x86._mm256_aesenc_epi128(st.s4, st.s5)
	s6_ := x86._mm256_aesenc_epi128(st.s5, st.s6)
	s7_ := x86._mm256_aesenc_epi128(st.s6, st.s7)
	st.s0, st.s1, st.s2, st.s3, st.s4, st.s5, st.s6, st.s7 = s0_, s1_, s2_, s3_, s4_, s5_, s6_, s7_
}

@(private="file", enable_target_feature=TARGET_FEATURES_128X2)
_absorb_hw_128x2 :: #force_inline proc "contextless" (st: ^State_HW_128X2, ai: []byte) {
	t0 := x86._mm256_loadu_si256((^x86.__m256i)(&ai[0]))
	t1 := x86._mm256_loadu_si256((^x86.__m256i)(&ai[32]))
	update_hw_128x2(st, t0, t1)
}

@(private="file", enable_target_feature=TARGET_FEATURES_128X2)
absorb_hw_128x2 :: proc "contextless" (st: ^State_HW_128X2, aad: []byte) #no_bounds_check {
	ai, l := aad, len(aad)

	for l >= _RATE_128X2 {
		_absorb_hw_128x2(st, ai)

		ai = ai[_RATE_128X2:]
		l -= _RATE_128X2
	}

	if l > 0 {
		tmp: [_RATE_128X2]byte
		copy(tmp[:], ai)
		_absorb_hw_128x2(st, tmp[:])
	}
}

@(private="file", require_results, enable_target_feature=TARGET_FEATURES_128X2)
z_hw_128x2 :: #force_inline proc "contextless" (st: ^State_HW_128X2, t0, t1: x86.__m256i) -> (x86.__m256i, x86.__m256i) {
	z0 := x86._mm256_xor_si256(
		t0,
		x86._mm256_xor_si256(
			st.s1,
			x86._mm256_xor_si256(
				st.s6,
				x86._mm256_and_si256(st.s2, st.s3),
			),
		),
	)

	z1 := x86._mm256_xor_si256(
		t1,
		x86._mm256_xor_si256(
			st.s2,
			x86._mm256_xor_si256(
				st.s5,
				x86._mm256_and_si256(st.s6, st.s7),
			),
		),
	)

	return z0, z1
}

@(private="file", enable_target_feature=TARGET_FEATURES_128X2)
_enc_hw_128x2 :: #force_inline proc "contextless" (st: ^State_HW_128X2, ci, xi: []byte) #no_bounds_check {
	t0 := x86._mm256_loadu_si256((^x86.__m256i)(&xi[0]))
	t1 := x86._mm256_loadu_si256((^x86.__m256i)(&xi[32]))
	update_hw_128x2(st, t0, t1)

	z0, z1 := z_hw_128x2(st, t0, t1)
	x86._mm256_storeu_si256((^x86.__m256i)(&ci[0]), z0)
	x86._mm256_storeu_si256((^x86.__m256i)(&ci[32]), z1)
}

@(private="file", enable_target_feature=TARGET_FEATURES_128X2)
enc_hw_128x2 :: proc "contextless" (st: ^State_HW_128X2, dst, src: []byte) #no_bounds_check {
	ci, xi, l := dst, src, len(src)

	for l >= _RATE_128X2 {
		_enc_hw_128x2(st, ci, xi)
		ci = ci[_RATE_128X2:]
		xi = xi[_RATE_128X2:]
		l -= _RATE_128X2
	}

	if l > 0 {
		tmp: [_RATE_128X2]byte
		copy(tmp[:], xi)
		_enc_hw_128x2(st, tmp[:], tmp[:])
		copy(ci, tmp[:l])
	}
}

@(private="file", enable_target_feature=TARGET_FEATURES_128X2)
_dec_hw_128x2 :: #force_inline proc "contextless" (st: ^State_HW_128X2, xi, ci: []byte) #no_bounds_check {
	t0 := x86._mm256_loadu_si256((^x86.__m256i)(&ci[0]))
	t1 := x86._mm256_loadu_si256((^x86.__m256i)(&ci[32]))
	z0, z1 := z_hw_128x2(st, t0, t1)

	update_hw_128x2(st, z0, z1)
	x86._mm256_storeu_si256((^x86.__m256i)(&xi[0]), z0)
	x86._mm256_storeu_si256((^x86.__m256i)(&xi[32]), z1)
}

@(private="file", enable_target_feature=TARGET_FEATURES_128X2)
_dec_partial_hw_128x2 :: #force_inline proc "contextless" (st: ^State_HW_128X2, xn, cn: []byte) #no_bounds_check {
	tmp: [_RATE_128X2]byte
	defer crypto.zero_explicit(&tmp, size_of(tmp))

	copy(tmp[:], cn)
	t0 := x86._mm256_loadu_si256((^x86.__m256i)(&tmp[0]))
	t1 := x86._mm256_loadu_si256((^x86.__m256i)(&tmp[32]))
	z0, z1 := z_hw_128x2(st, t0, t1)

	x86._mm256_storeu_si256((^x86.__m256i)(&tmp[0]), z0)
	x86._mm256_storeu_si256((^x86.__m256i)(&tmp[32]), z1)
	copy(xn, tmp[:])

	for off := len(xn); off < _RATE_128X2; off += 1 {
		tmp[off] = 0
	}
	z0 = x86._mm256_loadu_si256((^x86.__m256i)(&tmp[0]))
	z1 = x86._mm256_loadu_si256((^x86.__m256i)(&tmp[32]))
	update_hw_128x2(st, z0, z1)
}

@(private="file", enable_target_feature=TARGET_FEATURES_128X2)
dec_hw_128x2 :: proc "contextless" (st: ^State_HW_128X2, dst, src: []byte) #no_bounds_check {
	xi, ci, l := dst, src, len(src)

	for l >= _RATE_128X2 {
		_dec_hw_128x2(st, xi, ci)
		xi = xi[_RATE_128X2:]
		ci = ci[_RATE_128X2:]
		l -= _RATE_128X2
	}

	if l > 0 {
		_dec_partial_hw_128x2(st, xi, ci)
	}
}

@(private="file", enable_target_feature=TARGET_FEATURES_128X2)
finalize_hw_128x2 :: proc "contextless" (st: ^State_HW_128X2, tag: []byte, ad_len, msg_len: int) {
	u: [16]byte
	endian.unchecked_put_u64le(u[0:], 8 * u64(ad_len))
	endian.unchecked_put_u64le(u[8:], 8 * u64(msg_len))

	u_ := x86._mm_loadu_si128((^x86.__m128i)(&u[0]))
	t_ := x86._mm256_xor_si256(st.s2, x86._mm256_broadcastsi128_si256(u_))

	for _ in 0 ..< 7 {
		update_hw_128x2(st, t_, t_)
	}

	t0 := x86._mm256_xor_si256(x86._mm256_xor_si256(st.s0, st.s1), st.s2)
	t1 := x86._mm256_xor_si256(x86._mm256_xor_si256(st.s4, st.s5), st.s6)

	switch len(tag) {
	case TAG_SIZE_128:
		t2 := x86._mm256_xor_si256(x86._mm256_xor_si256(t0, t1), st.s3)

		t3 := x86._mm_xor_si128(
			x86._mm256_castsi256_si128(t2),
			x86._mm256_extracti128_si256(t2, 1),
		)

		x86._mm_storeu_si128((^x86.__m128i)(&tag[0]), t3)
	case TAG_SIZE_256:
		t0 = x86._mm256_xor_si256(t0, st.s3)
		t1 = x86._mm256_xor_si256(t1, st.s7)

		t2 := x86._mm256_xor_si256(
			x86._mm256_blend_epi32(t0, t1, 0xf0),
			x86._mm256_permute2x128_si256(t0, t1, 0x21),
		)

		x86._mm256_storeu_si256((^x86.__m256i)(&tag[0]), t2)
	}
}

@(private="file", enable_target_feature=TARGET_FEATURES_128X2)
reset_state_hw_128x2 :: proc "contextless" (st: ^State_HW_128X2) {
	crypto.zero_explicit(st, size_of(st^))
}

// seal encrypts the plaintext and authenticates the aad and ciphertext,
// with the provided Context and iv, stores the output in dst and tag.
//
// dst and plaintext MUST alias exactly or not at all.
@(enable_target_feature=TARGET_FEATURES_128X2)
seal_hw_128x2 :: proc(ctx: ^Context, dst, tag, iv, aad, plaintext: []byte) {
	ensure(ctx._is_initialized)

	_validate_common_slice_sizes(ctx, tag, iv, aad, plaintext)
	ensure(len(dst) == len(plaintext), "crypto/aegis: invalid destination ciphertext size")
	ensure(!bytes.alias_inexactly(dst, plaintext), "crypto/aegis: dst and plaintext alias inexactly")

	st: State_HW_128X2
	defer reset_state_hw_128x2(&st)

	init_hw_128x2(ctx, &st, iv)

	aad_len, pt_len := len(aad), len(plaintext)
	if aad_len > 0 {
		absorb_hw_128x2(&st, aad)
	}

	if pt_len > 0 {
		enc_hw_128x2(&st, dst, plaintext)
	}

	finalize_hw_128x2(&st, tag, aad_len, pt_len)
}

// open authenticates the aad and ciphertext, and decrypts the ciphertext,
// with the provided Context, iv, and tag, and stores the output in dst,
// returning true if and only if (⟺) the authentication was successful.  If authentication
// fails, the destination buffer will be zeroed.
//
// dst and plaintext MUST alias exactly or not at all.
@(require_results, enable_target_feature=TARGET_FEATURES_128X2)
open_hw_128x2 :: proc(ctx: ^Context, dst, iv, aad, ciphertext, tag: []byte) -> bool {
	ensure(ctx._is_initialized)

	_validate_common_slice_sizes(ctx, tag, iv, aad, ciphertext)
	ensure(len(dst) == len(ciphertext), "crypto/aegis: invalid destination plaintext size")
	ensure(!bytes.alias_inexactly(dst, ciphertext), "crypto/aegis: dst and ciphertext alias inexactly")

	tmp: [TAG_SIZE_256]byte
	derived_tag := tmp[:len(tag)]
	aad_len, ct_len := len(aad), len(ciphertext)

	st: State_HW_128X2
	defer reset_state_hw_128x2(&st)

	init_hw_128x2(ctx, &st, iv)

	if aad_len > 0 {
		absorb_hw_128x2(&st, aad)
	}

	if ct_len > 0 {
		dec_hw_128x2(&st, dst, ciphertext)
	}

	finalize_hw_128x2(&st, derived_tag, aad_len, ct_len)

	if crypto.compare_constant_time(tag, derived_tag) != 1 {
		crypto.zero_explicit(raw_data(derived_tag), len(derived_tag))
		crypto.zero_explicit(raw_data(dst), ct_len)
		return false
	}

	return true
}
