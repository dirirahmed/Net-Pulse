package intel

import (
	"encoding/xml"
	"html"
	"regexp"
	"strings"
	"time"
)

type rssFeed struct {
	Channel struct {
		Items []struct {
			Title       string `xml:"title"`
			Link        string `xml:"link"`
			Description string `xml:"description"`
			PubDate     string `xml:"pubDate"`
		} `xml:"item"`
	} `xml:"channel"`
}

var tagRE = regexp.MustCompile(`<[^>]*>`)

const maxSummary = 300

func parseRSS(data []byte) ([]Advisory, error) {
	var f rssFeed
	if err := xml.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	out := make([]Advisory, 0, len(f.Channel.Items))
	for _, it := range f.Channel.Items {
		link := strings.TrimSpace(it.Link)
		if link == "" || !strings.HasPrefix(link, "https://") {
			continue
		}
		out = append(out, Advisory{
			Title: strings.TrimSpace(html.UnescapeString(it.Title)), Link: link,
			Summary: summarize(it.Description), Published: rssTime(it.PubDate),
		})
	}
	return out, nil
}

// summarize turns an HTML description into one short plain-text paragraph.
func summarize(s string) string {
	s = html.UnescapeString(tagRE.ReplaceAllString(s, " "))
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > maxSummary {
		s = strings.TrimSpace(string(r[:maxSummary])) + "…"
	}
	return s
}

func rssTime(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC1123Z, time.RFC1123, "Mon, 2 Jan 2006 15:04:05 -0700", "Mon, 2 Jan 2006 15:04:05 MST", "Mon, 01/02/2006 - 15:04"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
