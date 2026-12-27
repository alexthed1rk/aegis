#+build amd64
package aegis

import "core:bytes"
import "core:crypto"
import "core:encoding/endian"
import "core:simd/x86"
import "core:sys/info"

is_hardware_accelerated_256x4 :: proc "contextless" () -> bool {
	req_features :: info.CPU_Features{
		.sse2,
		.avx,
		.avx2,
		.vaes,
		.avx512f,
	}
	return info.cpu_features() >= req_features
}

@(private="file")
State_HW_256X4 :: struct {
	s0: x86.__m512i,
	s1: x86.__m512i,
	s2: x86.__m512i,
	s3: x86.__m512i,
	s4: x86.__m512i,
	s5: x86.__m512i,
}

TARGET_FEATURES_256X4 :: "sse2,avx,avx2,avx512f,vaes"

@(private="file", enable_target_feature=TARGET_FEATURES_256X4)
init_hw_256x4 :: proc "contextless" (ctx: ^Context, st: ^State_HW_256X4, iv: []byte) {
	k0_v := x86._mm512_broadcast_i32x4(x86._mm_loadu_si128((^x86.__m128i)(&ctx._key[0])))
	k1_v := x86._mm512_broadcast_i32x4(x86._mm_loadu_si128((^x86.__m128i)(&ctx._key[16])))

	n0_v := x86._mm512_broadcast_i32x4(x86._mm_loadu_si128((^x86.__m128i)(&iv[0])))
	n1_v := x86._mm512_broadcast_i32x4(x86._mm_loadu_si128((^x86.__m128i)(&iv[16])))

	k0n0_v := x86._mm512_xor_si512(k0_v, n0_v)
	k1n1_v := x86._mm512_xor_si512(k1_v, n1_v)

	st.s0 = k0n0_v
	st.s1 = k1n1_v
	st.s2 = x86._mm512_broadcast_i32x4(x86._mm_loadu_si128((^x86.__m128i)(&_C1[0])))
	st.s3 = x86._mm512_broadcast_i32x4(x86._mm_loadu_si128((^x86.__m128i)(&_C0[0])))
	st.s4 = x86._mm512_xor_si512(k0_v, st.s3)
	st.s5 = x86._mm512_xor_si512(k1_v, st.s2)

	ctx_ := x86._mm512_set_epi64(0, 0x0303, 0, 0x0302, 0, 0x0301, 0, 0x0300)
	for _ in 0 ..< 4 {
		st.s3 = x86._mm512_xor_si512(st.s3, ctx_)
		st.s5 = x86._mm512_xor_si512(st.s5, ctx_)

		update_hw_256x4(st, k0_v)
		st.s3 = x86._mm512_xor_si512(st.s3, ctx_)
		st.s5 = x86._mm512_xor_si512(st.s5, ctx_)

		update_hw_256x4(st, k1_v)
		st.s3 = x86._mm512_xor_si512(st.s3, ctx_)
		st.s5 = x86._mm512_xor_si512(st.s5, ctx_)

		update_hw_256x4(st, k0n0_v)
		st.s3 = x86._mm512_xor_si512(st.s3, ctx_)
		st.s5 = x86._mm512_xor_si512(st.s5, ctx_)

		update_hw_256x4(st, k1n1_v)
	}
}

@(private="file", enable_target_feature=TARGET_FEATURES_256X4)
update_hw_256x4 :: #force_inline proc "contextless" (st: ^State_HW_256X4, m: x86.__m512i) {
	s0_ := x86._mm512_aesenc_epi128(st.s5, x86._mm512_xor_si512(st.s0, m))
	s1_ := x86._mm512_aesenc_epi128(st.s0, st.s1)
	s2_ := x86._mm512_aesenc_epi128(st.s1, st.s2)
	s3_ := x86._mm512_aesenc_epi128(st.s2, st.s3)
	s4_ := x86._mm512_aesenc_epi128(st.s3, st.s4)
	s5_ := x86._mm512_aesenc_epi128(st.s4, st.s5)
	st.s0, st.s1, st.s2, st.s3, st.s4, st.s5 = s0_, s1_, s2_, s3_, s4_, s5_
}

@(private="file", enable_target_feature=TARGET_FEATURES_256X4)
_absorb_hw_256x4 :: #force_inline proc "contextless" (st: ^State_HW_256X4, ai: []byte) {
	m := x86._mm512_loadu_si512((^x86.__m512i)(&ai[0]))
	update_hw_256x4(st, m)
}

@(private="file", enable_target_feature=TARGET_FEATURES_256X4)
absorb_hw_256x4 :: proc "contextless" (st: ^State_HW_256X4, aad: []byte) #no_bounds_check {
	ai, l := aad, len(aad)

	for l >= _RATE_256X4 {
		_absorb_hw_256x4(st, ai)

		ai = ai[_RATE_256X4:]
		l -= _RATE_256X4
	}

	if l > 0 {
		tmp: [_RATE_256X4]byte
		copy(tmp[:], ai)
		_absorb_hw_256x4(st, tmp[:])
	}
}

@(private="file", require_results, enable_target_feature=TARGET_FEATURES_256X4)
z_hw_256x4 :: #force_inline proc "contextless" (st: ^State_HW_256X4) -> x86.__m512i {
	z := x86._mm512_ternarylogic_epi64(st.s1, st.s4, st.s5, 0x96)
	return x86._mm512_ternarylogic_epi64(z, st.s2, st.s3, 0x78)
}

@(private="file", enable_target_feature=TARGET_FEATURES_256X4)
_enc_hw_256x4 :: #force_inline proc "contextless" (st: ^State_HW_256X4, ci, xi: []byte) #no_bounds_check {
	z := z_hw_256x4(st)

	xi_ := x86._mm512_loadu_si512((^x86.__m512i)(&xi[0]))
	update_hw_256x4(st, xi_)

	ci_ := x86._mm512_xor_si512(xi_, z)
	x86._mm512_storeu_si512((^x86.__m512i)(&ci[0]), ci_)
}

@(private="file", enable_target_feature=TARGET_FEATURES_256X4)
enc_hw_256x4 :: proc "contextless" (st: ^State_HW_256X4, dst, src: []byte) #no_bounds_check {
	ci, xi, l := dst, src, len(src)

	for l >= _RATE_256X4 {
		_enc_hw_256x4(st, ci, xi)
		ci = ci[_RATE_256X4:]
		xi = xi[_RATE_256X4:]
		l -= _RATE_256X4
	}

	if l > 0 {
		tmp: [_RATE_256X4]byte
		copy(tmp[:], xi)
		_enc_hw_256x4(st, tmp[:], tmp[:])
		copy(ci, tmp[:l])
	}
}

@(private="file", enable_target_feature=TARGET_FEATURES_256X4)
_dec_hw_256x4 :: #force_inline proc "contextless" (st: ^State_HW_256X4, xi, ci: []byte) #no_bounds_check {
	z := z_hw_256x4(st)

	ci_ := x86._mm512_loadu_si512((^x86.__m512i)(&ci[0]))
	xi_ := x86._mm512_xor_si512(ci_, z)

	update_hw_256x4(st, xi_)
	x86._mm512_storeu_si512((^x86.__m512i)(&xi[0]), xi_)
}

@(private="file", enable_target_feature=TARGET_FEATURES_256X4)
_dec_partial_hw_256x4 :: #force_inline proc "contextless" (st: ^State_HW_256X4, xn, cn: []byte) #no_bounds_check {
	tmp: [_RATE_256X4]byte
	defer crypto.zero_explicit(&tmp, size_of(tmp))

	z := z_hw_256x4(st)
	copy(tmp[:], cn)

	cn_ := x86._mm512_loadu_si512((^x86.__m512i)(&tmp[0]))
	xn_ := x86._mm512_xor_si512(cn_, z)

	x86._mm512_storeu_si512((^x86.__m512i)(&tmp[0]), xn_)
	copy(xn, tmp[:])

	for off := len(xn); off < _RATE_256X4; off += 1 {
		tmp[off] = 0
	}
	xn_ = x86._mm512_loadu_si512((^x86.__m512i)(&tmp[0]))
	update_hw_256x4(st, xn_)
}

@(private="file", enable_target_feature=TARGET_FEATURES_256X4)
dec_hw_256x4 :: proc "contextless" (st: ^State_HW_256X4, dst, src: []byte) #no_bounds_check {
	xi, ci, l := dst, src, len(src)

	for l >= _RATE_256X4 {
		_dec_hw_256x4(st, xi, ci)
		xi = xi[_RATE_256X4:]
		ci = ci[_RATE_256X4:]
		l -= _RATE_256X4
	}

	if l > 0 {
		_dec_partial_hw_256x4(st, xi, ci)
	}
}

@(private="file", enable_target_feature=TARGET_FEATURES_256X4)
finalize_hw_256x4 :: proc "contextless" (st: ^State_HW_256X4, tag: []byte, ad_len, msg_len: int) {
	u: [16]byte
	endian.unchecked_put_u64le(u[0:], 8 * u64(ad_len))
	endian.unchecked_put_u64le(u[8:], 8 * u64(msg_len))

	u_ := x86._mm_loadu_si128((^x86.__m128i)(&u[0]))
	t_ := x86._mm512_xor_si512(st.s3, x86._mm512_broadcast_i32x4(u_))

	for _ in 0 ..< 7 {
		update_hw_256x4(st, t_)
	}

	t0 := x86._mm512_ternarylogic_epi64(st.s0, st.s1, st.s2, 0x96)
	t1 := x86._mm512_ternarylogic_epi64(st.s3, st.s4, st.s5, 0x96)

	switch len(tag) {
	case TAG_SIZE_128:
		t2 := x86._mm512_xor_si512(t0, t1)

		t3 := x86._mm256_xor_si256(
			x86._mm512_castsi512_si256(t2),
			x86._mm512_extracti64x4_epi64(t2, 1),
		)

		t4 := x86._mm_xor_si128(
			x86._mm256_castsi256_si128(t3),
			x86._mm256_extracti128_si256(t3, 1),
		)

		x86._mm_storeu_si128((^x86.__m128i)(&tag[0]), t4)
	case TAG_SIZE_256:
		t2 := x86._mm256_xor_si256(
			x86._mm512_castsi512_si256(t0),
			x86._mm512_extracti64x4_epi64(t0, 1),
		)

		t3 := x86._mm256_xor_si256(
			x86._mm512_castsi512_si256(t1),
			x86._mm512_extracti64x4_epi64(t1, 1),
		)

		t4 := x86._mm256_xor_si256(
			x86._mm256_blend_epi32(t2, t3, 0xf0),
			x86._mm256_permute2x128_si256(t2, t3, 0x21),
		)

		x86._mm256_storeu_si256((^x86.__m256i)(&tag[0]), t4)
	}
}

@(private="file", enable_target_feature=TARGET_FEATURES_256X4)
reset_state_hw_256x4 :: proc "contextless" (st: ^State_HW_256X4) {
	crypto.zero_explicit(st, size_of(st^))
}

// seal encrypts the plaintext and authenticates the aad and ciphertext,
// with the provided Context and iv, stores the output in dst and tag.
//
// dst and plaintext MUST alias exactly or not at all.
@(enable_target_feature=TARGET_FEATURES_256X4)
seal_hw_256x4 :: proc(ctx: ^Context, dst, tag, iv, aad, plaintext: []byte) {
	ensure(ctx._is_initialized)

	_validate_common_slice_sizes(ctx, tag, iv, aad, plaintext)
	ensure(len(dst) == len(plaintext), "crypto/aegis: invalid destination ciphertext size")
	ensure(!bytes.alias_inexactly(dst, plaintext), "crypto/aegis: dst and plaintext alias inexactly")

	st: State_HW_256X4
	defer reset_state_hw_256x4(&st)

	init_hw_256x4(ctx, &st, iv)

	aad_len, pt_len := len(aad), len(plaintext)
	if aad_len > 0 {
		absorb_hw_256x4(&st, aad)
	}

	if pt_len > 0 {
		enc_hw_256x4(&st, dst, plaintext)
	}

	finalize_hw_256x4(&st, tag, aad_len, pt_len)
}

// open authenticates the aad and ciphertext, and decrypts the ciphertext,
// with the provided Context, iv, and tag, and stores the output in dst,
// returning true if and only if (⟺) the authentication was successful.  If authentication
// fails, the destination buffer will be zeroed.
//
// dst and plaintext MUST alias exactly or not at all.
@(require_results, enable_target_feature=TARGET_FEATURES_256X4)
open_hw_256x4 :: proc(ctx: ^Context, dst, iv, aad, ciphertext, tag: []byte) -> bool {
	ensure(ctx._is_initialized)

	_validate_common_slice_sizes(ctx, tag, iv, aad, ciphertext)
	ensure(len(dst) == len(ciphertext), "crypto/aegis: invalid destination plaintext size")
	ensure(!bytes.alias_inexactly(dst, ciphertext), "crypto/aegis: dst and ciphertext alias inexactly")

	tmp: [TAG_SIZE_256]byte
	derived_tag := tmp[:len(tag)]
	aad_len, ct_len := len(aad), len(ciphertext)

	st: State_HW_256X4
	defer reset_state_hw_256x4(&st)

	init_hw_256x4(ctx, &st, iv)

	if aad_len > 0 {
		absorb_hw_256x4(&st, aad)
	}

	if ct_len > 0 {
		dec_hw_256x4(&st, dst, ciphertext)
	}

	finalize_hw_256x4(&st, derived_tag, aad_len, ct_len)

	if crypto.compare_constant_time(tag, derived_tag) != 1 {
		crypto.zero_explicit(raw_data(derived_tag), len(derived_tag))
		crypto.zero_explicit(raw_data(dst), ct_len)
		return false
	}

	return true
}
