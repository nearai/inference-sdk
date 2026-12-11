package nearai_test

import nearai "github.com/nearai/inference-sdk/go"

// Compile the deprecated request and result types as an external caller.
var (
	_ = nearai.SystemOneRequest{
		State:     nearai.SystemOneContent("photo"),
		Questions: map[string]nearai.SystemOneQuestion{},
		Assets:    map[string]nearai.SystemOneImageAsset{"photo": {Format: "png", DataBase64: "YQ=="}},
	}
	_ = nearai.SystemOneResult{Data: nearai.SystemOneResponse{
		Answers: map[string]nearai.SystemOneAnswer{},
		Usage:   nearai.SystemOneUsage{},
	}}
	_ = nearai.SystemOneBoxCoordinates{Top: 0, Left: 0, Bottom: 1, Right: 1}
)
