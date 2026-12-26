package nearai

import (
	"encoding/json"

	ant "github.com/anthropics/anthropic-sdk-go/v2"
	asse "github.com/anthropics/anthropic-sdk-go/v2/packages/ssestream"
	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/packages/ssestream"
	"github.com/openai/openai-go/v3/responses"
)

type ChatCompletionsNewParams = openai.ChatCompletionNewParams
type ChatCompletion = openai.ChatCompletion
type ChatCompletionChunk = openai.ChatCompletionChunk
type ChatCompletionsStream = *ssestream.Stream[ChatCompletionChunk]
type ResponsesNewParams = responses.ResponseNewParams
type Response = responses.Response
type ResponseStreamEvent = responses.ResponseStreamEventUnion
type ResponsesStream = *ssestream.Stream[ResponseStreamEvent]
type MessagesNewParams = ant.MessageNewParams
type Message = ant.Message
type MessageStreamEvent = ant.MessageStreamEventUnion
type MessagesStream = *asse.Stream[MessageStreamEvent]
type EmbeddingNewParams = openai.EmbeddingNewParams
type ImageGenerateParams = openai.ImageGenerateParams

type CreateEmbeddingResponse struct {
	*openai.CreateEmbeddingResponse
	ID string `json:"id"`
}

func (r *CreateEmbeddingResponse) UnmarshalJSON(data []byte) error {
	var body openai.CreateEmbeddingResponse
	if err := json.Unmarshal(data, &body); err != nil {
		return err
	}
	*r = CreateEmbeddingResponse{CreateEmbeddingResponse: &body}
	return decodeResultID(body.JSON.ExtraFields["id"].Raw(), &r.ID)
}

type ImagesResponse struct {
	*openai.ImagesResponse
	ID string `json:"id"`
}

func (r *ImagesResponse) UnmarshalJSON(data []byte) error {
	var body openai.ImagesResponse
	if err := json.Unmarshal(data, &body); err != nil {
		return err
	}
	*r = ImagesResponse{ImagesResponse: &body}
	return decodeResultID(body.JSON.ExtraFields["id"].Raw(), &r.ID)
}

func decodeResultID(raw string, id *string) error {
	if raw == "" {
		return nil
	}
	return json.Unmarshal([]byte(raw), id)
}

// TextInput constructs a string input for Responses.
func TextInput(text string) responses.ResponseNewParamsInputUnion {
	return responses.ResponseNewParamsInputUnion{OfString: openai.String(text)}
}
