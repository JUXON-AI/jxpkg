package message

import (
	"strings"
	"testing"
)

func TestMessageTemplate(t *testing.T) {
	template := Template[string]{TitleTemplate: "{{event}}", BodyTemplate: "{{event}} {{time}}"}
	for _, vars := range []map[string]string{{"event": "test"}, {"event": "test", "time": "now", "extra": "!"}, {"event": strings.Repeat("赛", 121), "time": "now"}} {
		if _, _, err := renderMessage(template, vars); err == nil {
			t.Fatal("accepted invalid variables")
		}
	}
	title, body, err := renderMessage(template, map[string]string{"event": "{{time}}", "time": "12:30"})
	if err != nil || title != "{{time}}" || body != "{{time}} 12:30" {
		t.Fatal("recursive interpolation")
	}
}
