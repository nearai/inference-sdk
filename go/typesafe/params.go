// Package typesafe provides System One request types.
package typesafe

import "github.com/nearai/inference-sdk/go/internal/systemone"

type SystemOneContent = systemone.SystemOneContent
type SystemOneQuestion = systemone.SystemOneQuestion
type SystemOneNoulCriteria = systemone.SystemOneNoulCriteria
type SystemOneNoulQuestion = systemone.SystemOneNoulQuestion
type SystemOneChoiceQuestion = systemone.SystemOneChoiceQuestion
type SystemOneScoreQuestion = systemone.SystemOneScoreQuestion
type SystemOneBoxQuestion = systemone.SystemOneBoxQuestion
type SystemOneQuestions = systemone.SystemOneQuestions
type SystemOneParams = systemone.SystemOneParams
type SystemOneImageFormat = systemone.SystemOneImageFormat
type SystemOneImageAsset = systemone.SystemOneImageAsset

const (
	SystemOnePNG  = systemone.SystemOnePNG
	SystemOneJPG  = systemone.SystemOneJPG
	SystemOneJPEG = systemone.SystemOneJPEG
)

type SystemOneAnswer = systemone.SystemOneAnswer
type SystemOneAnswers = systemone.SystemOneAnswers
type SystemOneBoxAnswer = systemone.SystemOneBoxAnswer
type SystemOneBoxCoordinates = systemone.SystemOneBoxCoordinates
type SystemOneChoiceAnswer = systemone.SystemOneChoiceAnswer
type SystemOneDecision = systemone.SystemOneDecision
type SystemOneNoulAnswer = systemone.SystemOneNoulAnswer
type SystemOneResponse = systemone.SystemOneResponse
type SystemOneResult = systemone.SystemOneResult
type SystemOneScoreAnswer = systemone.SystemOneScoreAnswer
type SystemOneUsage = systemone.SystemOneUsage

// Deprecated: Use SystemOneParams instead.
type SystemOneRequest = SystemOneParams
