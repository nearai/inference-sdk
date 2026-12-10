package ant

import (
	upstream "github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/packages/ssestream"
)

type MessagesNewParams = upstream.MessageNewParams
type Message = upstream.Message
type MessageStreamEvent = upstream.MessageStreamEventUnion
type MessagesStream = *ssestream.Stream[MessageStreamEvent]
