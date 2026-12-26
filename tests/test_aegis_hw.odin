#+build amd64
package test_aegis

import "base:runtime"
import "core:encoding/hex"
import "core:testing"
import aegis ".."

@(test, enable_target_feature=aegis.TARGET_FEATURES_256X4)
test_seal_aegis_hw_256x4_1 :: proc (t: ^testing.T) {
	if !aegis.is_hardware_accelerated_256x4() {
		return
	}

	runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()

	key_string := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	iv_string  := "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"

	tag1_truth := "3b7fee6cee7bf17888ad11ed2397beb4"
	tag2_truth := "6093a1a8aab20ec635dc1ca71745b01b5bec4fc444c9ffbebd710d4a34d20eaf"

	key_data, _ := hex.decode(transmute([]byte)key_string, context.temp_allocator)
	iv_data,  _ := hex.decode(transmute([]byte)iv_string,  context.temp_allocator)

	ctx: aegis.Context = ---
	aegis.init(&ctx, key_data)

	tag1_: [aegis.TAG_SIZE_128]byte
	tag2_: [aegis.TAG_SIZE_256]byte
	aegis.seal_hw_256x4(&ctx, nil, tag1_[:], iv_data, nil, nil)
	aegis.seal_hw_256x4(&ctx, nil, tag2_[:], iv_data, nil, nil)

	tag1 := string(hex.encode(tag1_[:], context.temp_allocator))
	tag2 := string(hex.encode(tag2_[:], context.temp_allocator))

	testing.expectf(t, tag1 == tag1_truth, "crypto/aegis: expected: %s for seal, but got %s instead", tag1_truth, tag1)
	testing.expectf(t, tag2 == tag2_truth, "crypto/aegis: expected: %s for seal, but got %s instead", tag2_truth, tag2)
}

@(test, enable_target_feature=aegis.TARGET_FEATURES_256X4)
test_seal_aegis_hw_256x4_2 :: proc (t: ^testing.T) {
	if !aegis.is_hardware_accelerated_256x4() {
		return
	}

	runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()

	key_string := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	iv_string  := "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
	aad_string := "0102030401020304"

	msg_string := (
		"04050607040506070405060704050607" +
		"04050607040506070405060704050607" +
		"04050607040506070405060704050607" +
		"04050607040506070405060704050607" +
		"04050607040506070405060704050607" +
		"04050607040506070405060704050607" +
		"04050607040506070405060704050607" +
		"0405060704050607"
	)

	dst_string := (
		"bfc2085b7e8017da99b0b6d646ae4d01" +
		"f4ba8f2e7dfca1d759ae48a135139b9a" +
		"aac6b4f5db810d426be1fdaff4e14541" +
		"53a34b11da78ed7e418ee2ee9853042e" +
		"95536aecbb694cea1b16a478eb0d4d1b" +
		"f6509b1ce652a45af58e0e46ffccfa2d" +
		"0426e702391d2ff5813808b81748a490" +
		"dd656465fed61f09"
	)

	tag1_truth := "b63b611b13975e2f3dc3cb6c2397bfcd"
	tag2_truth := "7847eace74409ee56c8f4cf63a9c2841ce7c8bd567d7c0ca514c879a190b978c"

	key_data, _ := hex.decode(transmute([]byte)key_string, context.temp_allocator)
	iv_data,  _ := hex.decode(transmute([]byte)iv_string,  context.temp_allocator)
	aad_data, _ := hex.decode(transmute([]byte)aad_string, context.temp_allocator)
	msg_data, _ := hex.decode(transmute([]byte)msg_string, context.temp_allocator)
	dst_data, _ := hex.decode(transmute([]byte)dst_string, context.temp_allocator)

	ctx: aegis.Context = ---
	aegis.init(&ctx, key_data)

	tag1_: [aegis.TAG_SIZE_128]byte
	tag2_: [aegis.TAG_SIZE_256]byte
	aegis.seal_hw_256x4(&ctx, dst_data, tag1_[:], iv_data, aad_data, msg_data)
	aegis.seal_hw_256x4(&ctx, dst_data, tag2_[:], iv_data, aad_data, msg_data)

	tag1 := string(hex.encode(tag1_[:], context.temp_allocator))
	tag2 := string(hex.encode(tag2_[:], context.temp_allocator))

	testing.expectf(t, tag1 == tag1_truth, "crypto/aegis: expected: %s for seal, but got %s instead", tag1_truth, tag1)
	testing.expectf(t, tag2 == tag2_truth, "crypto/aegis: expected: %s for seal, but got %s instead", tag2_truth, tag2)
}

@(test, enable_target_feature=aegis.TARGET_FEATURES_256X2)
test_seal_aegis_hw_256x2_1 :: proc (t: ^testing.T) {
	if !aegis.is_hardware_accelerated_256x2() {
		return
	}

	runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()

	key_string := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	iv_string  := "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"

	tag1_truth := "62cdbab084c83dacdb945bb446f049c8"
	tag2_truth := "25d7e799b49a80354c3f881ac2f1027f471a5d293052bd9997abd3ae84014bb7"

	key_data, _ := hex.decode(transmute([]byte)key_string, context.temp_allocator)
	iv_data,  _ := hex.decode(transmute([]byte)iv_string,  context.temp_allocator)

	ctx: aegis.Context = ---
	aegis.init(&ctx, key_data)

	tag1_: [aegis.TAG_SIZE_128]byte
	tag2_: [aegis.TAG_SIZE_256]byte
	aegis.seal_hw_256x2(&ctx, nil, tag1_[:], iv_data, nil, nil)
	aegis.seal_hw_256x2(&ctx, nil, tag2_[:], iv_data, nil, nil)

	tag1 := string(hex.encode(tag1_[:], context.temp_allocator))
	tag2 := string(hex.encode(tag2_[:], context.temp_allocator))

	testing.expectf(t, tag1 == tag1_truth, "crypto/aegis: expected: %s for seal, but got %s instead", tag1_truth, tag1)
	testing.expectf(t, tag2 == tag2_truth, "crypto/aegis: expected: %s for seal, but got %s instead", tag2_truth, tag2)
}

@(test, enable_target_feature=aegis.TARGET_FEATURES_256X2)
test_seal_aegis_hw_256x2_2 :: proc (t: ^testing.T) {
	if !aegis.is_hardware_accelerated_256x2() {
		return
	}

	runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()

	key_string := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	iv_string  := "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
	aad_string := "0102030401020304"

	msg_string := (
		"04050607040506070405060704050607" +
		"04050607040506070405060704050607" +
		"04050607040506070405060704050607" +
		"04050607040506070405060704050607" +
		"04050607040506070405060704050607" +
		"04050607040506070405060704050607" +
		"04050607040506070405060704050607" +
		"0405060704050607"
	)

	dst_string := (
		"72120c2ea8236180d67859001f472907" +
		"7b7064c414384fe3a7b52f1571f4f8a7" +
		"d0f01e18db4f3bc0adb150702e5d147a" +
		"8d36522132761b994c1bd395589e2ccf" +
		"0790dfe2a3d12d61cd666b2859827739" +
		"db4037dd3124c78424459376f6cac08e" +
		"1a7223a2a43e398ce6385cd654a19f48" +
		"1cba3b8f25910b42"
	)

	tag1_truth := "635d391828520bf1512763f0c8f5cdbd"
	tag2_truth := "b5668d3317159e9cc5d46e4803c3a76ad63bb42b3f47956d94f30db8cb366ad7"

	key_data, _ := hex.decode(transmute([]byte)key_string, context.temp_allocator)
	iv_data,  _ := hex.decode(transmute([]byte)iv_string,  context.temp_allocator)
	aad_data, _ := hex.decode(transmute([]byte)aad_string, context.temp_allocator)
	msg_data, _ := hex.decode(transmute([]byte)msg_string, context.temp_allocator)
	dst_data, _ := hex.decode(transmute([]byte)dst_string, context.temp_allocator)

	ctx: aegis.Context = ---
	aegis.init(&ctx, key_data)

	tag1_: [aegis.TAG_SIZE_128]byte
	tag2_: [aegis.TAG_SIZE_256]byte
	aegis.seal_hw_256x2(&ctx, dst_data, tag1_[:], iv_data, aad_data, msg_data)
	aegis.seal_hw_256x2(&ctx, dst_data, tag2_[:], iv_data, aad_data, msg_data)

	tag1 := string(hex.encode(tag1_[:], context.temp_allocator))
	tag2 := string(hex.encode(tag2_[:], context.temp_allocator))

	testing.expectf(t, tag1 == tag1_truth, "crypto/aegis: expected: %s for seal, but got %s instead", tag1_truth, tag1)
	testing.expectf(t, tag2 == tag2_truth, "crypto/aegis: expected: %s for seal, but got %s instead", tag2_truth, tag2)
}
