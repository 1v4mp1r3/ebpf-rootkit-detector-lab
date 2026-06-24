package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"sort"
	"time"

	"github.com/1v4mp1r3/ebpf-rootkit-detector-lab/internal/events"
	"github.com/1v4mp1r3/ebpf-rootkit-detector-lab/internal/metrics"
	"github.com/1v4mp1r3/ebpf-rootkit-detector-lab/internal/rules"
)

type Report struct {
	GeneratedAt time.Time       `json:"generated_at"`
	Source      string          `json:"source"`
	Summary     metrics.Summary `json:"summary"`
	Findings    []rules.Finding `json:"findings"`
}

func New(source string, input []events.Event, findings []rules.Finding) Report {
	return Report{
		GeneratedAt: time.Now().UTC(),
		Source:      source,
		Summary:     metrics.BuildSummary(input, findings),
		Findings:    findings,
	}
}

func WriteJSON(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func WriteText(w io.Writer, r Report) error {
	if _, err := fmt.Fprintf(w, "Rootwatch report\nSource: %s\nGenerated: %s\nEvents: %d\nFindings: %d\n\n",
		r.Source, r.GeneratedAt.Format(time.RFC3339), r.Summary.TotalEvents, r.Summary.TotalFindings); err != nil {
		return err
	}
	if len(r.Findings) == 0 {
		_, err := fmt.Fprintln(w, "No findings.")
		return err
	}
	for _, f := range r.Findings {
		if _, err := fmt.Fprintf(w, "[%s] %s (%s)\n  %s\n  Event: %s\n  Next: %s\n\n",
			f.Severity, f.Title, f.RuleID, f.Description, f.Event.Summary(), f.Recommendation); err != nil {
			return err
		}
	}
	return nil
}

func WriteHTML(w io.Writer, r Report) error {
	view := struct {
		Report
		SeverityKeys []string
	}{
		Report:       r,
		SeverityKeys: sortedKeys(r.Summary.FindingsBySeverity),
	}
	return htmlTemplate.Execute(w, view)
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

var htmlTemplate = template.Must(template.New("report").Parse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Rootwatch Report</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0b1014;
      --panel: #101820;
      --panel-2: #16212b;
      --text: #edf4f8;
      --muted: #9db0bf;
      --line: #263643;
      --critical: #ff5b6e;
      --high: #ffb156;
      --medium: #f3d66b;
      --low: #71c7ec;
      --ok: #79d89d;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font: 14px/1.55 Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    header {
      padding: 42px clamp(20px, 6vw, 72px) 28px;
      border-bottom: 1px solid var(--line);
      background: linear-gradient(120deg, #0f171d, #101a21 46%, #18231d);
    }
    h1 { margin: 0 0 8px; font-size: clamp(30px, 4vw, 54px); letter-spacing: 0; }
    p { color: var(--muted); margin: 0; max-width: 920px; }
    main { padding: 28px clamp(20px, 6vw, 72px) 56px; }
    .stats { display: grid; gap: 12px; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); margin-bottom: 28px; }
    .stat, .finding {
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 8px;
      padding: 16px;
    }
    .stat strong { display: block; font-size: 28px; line-height: 1.1; }
    .stat span { color: var(--muted); }
    .finding { margin: 12px 0; }
    .finding h2 { margin: 0 0 8px; font-size: 18px; letter-spacing: 0; }
    .meta { display: flex; flex-wrap: wrap; gap: 8px; margin: 10px 0; }
    .pill {
      border-radius: 999px;
      padding: 4px 9px;
      background: var(--panel-2);
      color: var(--muted);
      border: 1px solid var(--line);
      font-size: 12px;
    }
    .critical { color: var(--critical); }
    .high { color: var(--high); }
    .medium { color: var(--medium); }
    .low { color: var(--low); }
    code {
      display: block;
      padding: 10px 12px;
      overflow: auto;
      background: #0a0f13;
      border: 1px solid var(--line);
      border-radius: 6px;
      color: #c9d8e3;
    }
  </style>
</head>
<body>
  <header>
    <h1>Rootwatch Report</h1>
    <p>Source: {{.Source}}. Generated at {{.GeneratedAt.Format "2006-01-02 15:04:05 UTC"}}.</p>
  </header>
  <main>
    <section class="stats">
      <div class="stat"><strong>{{.Summary.TotalEvents}}</strong><span>normalized events</span></div>
      <div class="stat"><strong>{{.Summary.TotalFindings}}</strong><span>rule findings</span></div>
      {{range .SeverityKeys}}
      <div class="stat"><strong>{{index $.Summary.FindingsBySeverity .}}</strong><span>{{.}} findings</span></div>
      {{end}}
    </section>
    <section>
      {{if .Findings}}
      {{range .Findings}}
      <article class="finding">
        <h2><span class="{{.Severity}}">[{{.Severity}}]</span> {{.Title}}</h2>
        <div class="meta">
          <span class="pill">{{.RuleID}}</span>
          {{range .Tags}}<span class="pill">{{.}}</span>{{end}}
        </div>
        <p>{{.Description}}</p>
        <p><strong>Recommendation:</strong> {{.Recommendation}}</p>
        <code>{{.Event.Summary}}</code>
      </article>
      {{end}}
      {{else}}
      <article class="finding"><h2 class="low">No findings</h2><p>The replay did not match any configured anomaly rules.</p></article>
      {{end}}
    </section>
  </main>
</body>
</html>`))
