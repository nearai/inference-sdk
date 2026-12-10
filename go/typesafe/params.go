// Package typesafe provides System One request types.
package typesafe

import nearai "github.com/nearai/inference-sdk/go"

type SystemOneContent = nearai.SystemOneContent
type SystemOneQuestion = nearai.SystemOneQuestion
type SystemOneNoulCriteria = nearai.SystemOneNoulCriteria
type SystemOneNoulQuestion = nearai.SystemOneNoulQuestion
type SystemOneChoiceQuestion = nearai.SystemOneChoiceQuestion
type SystemOneScoreQuestion = nearai.SystemOneScoreQuestion
type SystemOneBoxQuestion = nearai.SystemOneBoxQuestion
type SystemOneQuestions = nearai.SystemOneQuestions
type SystemOneParams = nearai.SystemOneParams
type SystemOneImageFormat = nearai.SystemOneImageFormat
type SystemOneImageAsset = nearai.SystemOneImageAsset

const (
	SystemOnePNG  = nearai.SystemOnePNG
	SystemOneJPG  = nearai.SystemOneJPG
	SystemOneJPEG = nearai.SystemOneJPEG
)
