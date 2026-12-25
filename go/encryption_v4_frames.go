package nearai

import (
	"encoding/binary"
	"math"
	"math/bits"
)

func padmeLen(length int) int {
	if length <= 1 {
		return length
	}
	e := bits.Len(uint(length)) - 1
	s := bits.Len(uint(e))
	z := e - s
	if z <= 0 {
		return length
	}
	mask := (1 << z) - 1
	return (length + mask) &^ mask
}

func paddedFrameLen(unpaddedLen, minBlock int) int {
	p := padmeLen(unpaddedLen)
	if p < minBlock {
		p = minBlock
	}
	rem := p % minBlock
	if rem == 0 {
		return p
	}
	return p + (minBlock - rem)
}

func encodeV4RequestFrame(clientUnixSecs uint64, requestNonce [16]byte, innerJSON []byte) ([]byte, error) {
	if uint64(len(innerJSON)) > math.MaxUint32 {
		return nil, failure("api.invalid_input", nil)
	}
	unpadded := e2eeV4RequestHeaderLen + len(innerJSON)
	target := paddedFrameLen(unpadded, e2eeV4RequestMinPadBlock)
	out := make([]byte, target)
	out[0] = e2eeV4FrameVersion
	binary.BigEndian.PutUint64(out[1:9], clientUnixSecs)
	copy(out[9:25], requestNonce[:])
	binary.BigEndian.PutUint32(out[25:29], uint32(len(innerJSON)))
	copy(out[e2eeV4RequestHeaderLen:], innerJSON)
	return out, nil
}

func decodeV4RequestFrame(frame []byte) (uint64, [16]byte, []byte, error) {
	var nonce [16]byte
	if len(frame) < e2eeV4RequestHeaderLen || frame[0] != e2eeV4FrameVersion {
		return 0, nonce, nil, failure("e2ee.decryption_failed", nil)
	}
	unixSecs := binary.BigEndian.Uint64(frame[1:9])
	copy(nonce[:], frame[9:25])
	innerLenU32 := binary.BigEndian.Uint32(frame[25:29])
	if innerLenU32 == 0 || uint64(e2eeV4RequestHeaderLen)+uint64(innerLenU32) > uint64(len(frame)) {
		return 0, nonce, nil, failure("e2ee.decryption_failed", nil)
	}
	payloadEnd := e2eeV4RequestHeaderLen + int(innerLenU32)
	if len(frame) != paddedFrameLen(payloadEnd, e2eeV4RequestMinPadBlock) {
		return 0, nonce, nil, failure("e2ee.decryption_failed", nil)
	}
	var padNonZero byte
	for _, b := range frame[payloadEnd:] {
		padNonZero |= b
	}
	if padNonZero != 0 {
		return 0, nonce, nil, failure("e2ee.decryption_failed", nil)
	}
	return unixSecs, nonce, frame[e2eeV4RequestHeaderLen:payloadEnd], nil
}

func encodeV4ResponseFrame(innerJSON []byte) ([]byte, error) {
	if uint64(len(innerJSON)) > math.MaxUint32 {
		return nil, failure("api.invalid_input", nil)
	}
	unpadded := e2eeV4ResponseHeaderLen + len(innerJSON)
	target := paddedFrameLen(unpadded, e2eeV4RespMinPadBlock)
	out := make([]byte, target)
	binary.BigEndian.PutUint32(out[0:4], uint32(len(innerJSON)))
	copy(out[e2eeV4ResponseHeaderLen:], innerJSON)
	return out, nil
}

func decodeV4ResponseFrame(frame []byte) ([]byte, error) {
	if len(frame) < e2eeV4ResponseHeaderLen {
		return nil, failure("e2ee.decryption_failed", nil)
	}
	innerLenU32 := binary.BigEndian.Uint32(frame[0:4])
	if innerLenU32 == 0 || uint64(e2eeV4ResponseHeaderLen)+uint64(innerLenU32) > uint64(len(frame)) {
		return nil, failure("e2ee.decryption_failed", nil)
	}
	payloadEnd := e2eeV4ResponseHeaderLen + int(innerLenU32)
	if len(frame) != paddedFrameLen(payloadEnd, e2eeV4RespMinPadBlock) {
		return nil, failure("e2ee.decryption_failed", nil)
	}
	var padNonZero byte
	for _, b := range frame[payloadEnd:] {
		padNonZero |= b
	}
	if padNonZero != 0 {
		return nil, failure("e2ee.decryption_failed", nil)
	}
	return frame[e2eeV4ResponseHeaderLen:payloadEnd], nil
}
