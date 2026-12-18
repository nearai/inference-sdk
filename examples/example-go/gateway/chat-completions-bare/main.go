package main

import (
	"context"
	"log"
	"time"

	"example.com/nearai-inference-example/internal/demo"
)

func main() {
	c, err := demo.ConfigurationForModel(false, "deepseek-ai/DeepSeek-V4.1-Flash-1017")
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	if err = demo.RunBare(ctx, c, false); err != nil {
		log.Fatal(err)
	}
}
