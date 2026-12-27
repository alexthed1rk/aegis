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

@(test, enable_target_feature=aegis.TARGET_FEATURES_128X2)
test_seal_aegis_hw_128x2_1 :: proc (t: ^testing.T) {
	if !aegis.is_hardware_accelerated_128x2() {
		return
	}

	runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()

	key_string := "000102030405060708090a0b0c0d0e0f"
	iv_string  := "101112131415161718191a1b1c1d1e1f"

	tag1_truth := "63117dc57756e402819a82e13eca8379"
	tag2_truth := "b92c71fdbd358b8a4de70b27631ace90cffd9b9cfba82028412bac41b4f53759"

	key_data, _ := hex.decode(transmute([]byte)key_string, context.temp_allocator)
	iv_data,  _ := hex.decode(transmute([]byte)iv_string,  context.temp_allocator)

	ctx: aegis.Context = ---
	aegis.init(&ctx, key_data)

	tag1_: [aegis.TAG_SIZE_128]byte
	tag2_: [aegis.TAG_SIZE_256]byte
	aegis.seal_hw_128x2(&ctx, nil, tag1_[:], iv_data, nil, nil)
	aegis.seal_hw_128x2(&ctx, nil, tag2_[:], iv_data, nil, nil)

	tag1 := string(hex.encode(tag1_[:], context.temp_allocator))
	tag2 := string(hex.encode(tag2_[:], context.temp_allocator))

	testing.expectf(t, tag1 == tag1_truth, "crypto/aegis: expected: %s for seal, but got %s instead", tag1_truth, tag1)
	testing.expectf(t, tag2 == tag2_truth, "crypto/aegis: expected: %s for seal, but got %s instead", tag2_truth, tag2)
}

@(test, enable_target_feature=aegis.TARGET_FEATURES_128X2)
test_seal_aegis_hw_128x2_2 :: proc (t: ^testing.T) {
	if !aegis.is_hardware_accelerated_128x2() {
		return
	}

	runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()

	key_string := "000102030405060708090a0b0c0d0e0f"
	iv_string  := "101112131415161718191a1b1c1d1e1f"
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
		"5795544301997f93621b278809d6331b" +
		"3bfa6f18e90db12c4aa35965b5e98c5f" +
		"c6fb4e54bcb6111842c20637252eff74" +
		"7cb3a8f85b37de80919a589fe0f24872" +
		"bc926360696739e05520647e390989e1" +
		"eb5fd42f99678a0276a498f8c454761c" +
		"9d6aacb647ad56be62b29c22cd4b5761" +
		"b38f43d5a5ee062f"
	)

	tag1_truth := "1aebc200804f405cab637f2adebb6d77"
	tag2_truth := "c471876f9b4978c44f2ae1ce770cdb11a094ee3feca64e7afcd48bfe52c60eca"

	key_data, _ := hex.decode(transmute([]byte)key_string, context.temp_allocator)
	iv_data,  _ := hex.decode(transmute([]byte)iv_string,  context.temp_allocator)
	aad_data, _ := hex.decode(transmute([]byte)aad_string, context.temp_allocator)
	msg_data, _ := hex.decode(transmute([]byte)msg_string, context.temp_allocator)
	dst_data, _ := hex.decode(transmute([]byte)dst_string, context.temp_allocator)

	ctx: aegis.Context = ---
	aegis.init(&ctx, key_data)

	tag1_: [aegis.TAG_SIZE_128]byte
	tag2_: [aegis.TAG_SIZE_256]byte
	aegis.seal_hw_128x2(&ctx, dst_data, tag1_[:], iv_data, aad_data, msg_data)
	aegis.seal_hw_128x2(&ctx, dst_data, tag2_[:], iv_data, aad_data, msg_data)

	tag1 := string(hex.encode(tag1_[:], context.temp_allocator))
	tag2 := string(hex.encode(tag2_[:], context.temp_allocator))

	testing.expectf(t, tag1 == tag1_truth, "crypto/aegis: expected: %s for seal, but got %s instead", tag1_truth, tag1)
	testing.expectf(t, tag2 == tag2_truth, "crypto/aegis: expected: %s for seal, but got %s instead", tag2_truth, tag2)
}

@(test, enable_target_feature=aegis.TARGET_FEATURES_128X4)
test_seal_aegis_hw_128x4_1 :: proc (t: ^testing.T) {
	if !aegis.is_hardware_accelerated_128x4() {
		return
	}

	runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()

	key_string := "000102030405060708090a0b0c0d0e0f"
	iv_string  := "101112131415161718191a1b1c1d1e1f"

	tag1_truth := "5bef762d0947c00455b97bb3af30dfa3"
	tag2_truth := "a4b25437f4be93cfa856a2f27e4416b42cac79fd4698f2cdbe6af25673e10a68"

	key_data, _ := hex.decode(transmute([]byte)key_string, context.temp_allocator)
	iv_data,  _ := hex.decode(transmute([]byte)iv_string,  context.temp_allocator)

	ctx: aegis.Context = ---
	aegis.init(&ctx, key_data)

	tag1_: [aegis.TAG_SIZE_128]byte
	tag2_: [aegis.TAG_SIZE_256]byte
	aegis.seal_hw_128x4(&ctx, nil, tag1_[:], iv_data, nil, nil)
	aegis.seal_hw_128x4(&ctx, nil, tag2_[:], iv_data, nil, nil)

	tag1 := string(hex.encode(tag1_[:], context.temp_allocator))
	tag2 := string(hex.encode(tag2_[:], context.temp_allocator))

	testing.expectf(t, tag1 == tag1_truth, "crypto/aegis: expected: %s for seal, but got %s instead", tag1_truth, tag1)
	testing.expectf(t, tag2 == tag2_truth, "crypto/aegis: expected: %s for seal, but got %s instead", tag2_truth, tag2)
}

@(test, enable_target_feature=aegis.TARGET_FEATURES_128X4)
test_seal_aegis_hw_128x4_2 :: proc (t: ^testing.T) {
	if !aegis.is_hardware_accelerated_128x4() {
		return
	}

	runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()

	key_string := "000102030405060708090a0b0c0d0e0f"
	iv_string  := "101112131415161718191a1b1c1d1e1f"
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
		"e836118562f4479c9d35c17356a83311" +
		"4c21f9aa39e4dda5e5c87f4152a00fce" +
		"9a7c38f832eafe8b1c12f8a7cf12a81a" +
		"1ad8a9c24ba9dedfbdaa586ffea67ddc" +
		"801ea97d9ab4a872f42d0e352e2713da" +
		"cd609f9442c17517c5a29daf3e2a3fac" +
		"4ff6b1380c4e46df7b086af6ce6bc1ed" +
		"594b8dd64aed2a7e"
	)

	tag1_truth := "0e56ab94e2e85db80f9d54010caabfb4"
	tag2_truth := "69abf0f64a137dd6e122478d777e98bc422823006cf57f5ee822dd78397230b2"

	key_data, _ := hex.decode(transmute([]byte)key_string, context.temp_allocator)
	iv_data,  _ := hex.decode(transmute([]byte)iv_string,  context.temp_allocator)
	aad_data, _ := hex.decode(transmute([]byte)aad_string, context.temp_allocator)
	msg_data, _ := hex.decode(transmute([]byte)msg_string, context.temp_allocator)
	dst_data, _ := hex.decode(transmute([]byte)dst_string, context.temp_allocator)

	ctx: aegis.Context = ---
	aegis.init(&ctx, key_data)

	tag1_: [aegis.TAG_SIZE_128]byte
	tag2_: [aegis.TAG_SIZE_256]byte
	aegis.seal_hw_128x4(&ctx, dst_data, tag1_[:], iv_data, aad_data, msg_data)
	aegis.seal_hw_128x4(&ctx, dst_data, tag2_[:], iv_data, aad_data, msg_data)

	tag1 := string(hex.encode(tag1_[:], context.temp_allocator))
	tag2 := string(hex.encode(tag2_[:], context.temp_allocator))

	testing.expectf(t, tag1 == tag1_truth, "crypto/aegis: expected: %s for seal, but got %s instead", tag1_truth, tag1)
	testing.expectf(t, tag2 == tag2_truth, "crypto/aegis: expected: %s for seal, but got %s instead", tag2_truth, tag2)
}
