package route

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/IceWhaleTech/CasaOS-Common/external"
	"github.com/IceWhaleTech/CasaOS-Common/utils/logger"
	message_bus "github.com/IceWhaleTech/CasaOS-UserService/codegen/message_bus"
	"github.com/IceWhaleTech/CasaOS-UserService/model"
	"github.com/IceWhaleTech/CasaOS-UserService/pkg/config"
	"github.com/IceWhaleTech/CasaOS-UserService/service"
	"go.uber.org/zap"
	"golang.org/x/net/websocket"
)

func EventListen() {
	for {
		if err := listenEvents(); err != nil {
			logger.Error("message bus connection failed, reconnecting", zap.Error(err))
		}
		time.Sleep(5 * time.Second)
	}
}

// listenEvents stores the events of one connection until it fails.
func listenEvents() error {
	// read again each time: the message bus gets a new port when it restarts
	messageBusUrl, err := external.GetMessageBusAddress(config.CommonInfo.RuntimePath)
	if err != nil {
		return err
	}

	wsURL := fmt.Sprintf("ws://%s/event/%s", strings.ReplaceAll(messageBusUrl, "http://", ""), "local-storage")
	ws, err := websocket.Dial(wsURL, "", "http://localhost")
	if err != nil {
		return err
	}
	defer ws.Close()

	logger.Info("subscribed to", zap.Any("url", wsURL))

	// a decoder on the stream reads whole events of any size, also ones split across frames
	decoder := json.NewDecoder(ws)
	for {
		var event message_bus.Event
		if err := decoder.Decode(&event); err != nil {
			return err
		}
		if event.Uuid == nil || *event.Uuid == "" || event.Name == "local-storage:raid_status" {
			continue
		}
		propertiesStr, err := json.Marshal(event.Properties)
		if err != nil {
			logger.Error("marshal error", zap.Any("err", err.Error()), zap.Any("event", event))
			continue
		}
		service.MyService.Event().CreateEvemt(model.EventModel{
			SourceID:   event.SourceID,
			Name:       event.Name,
			Properties: string(propertiesStr),
			UUID:       *event.Uuid,
		})
	}
}
