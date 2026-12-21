using System.Net;
using System.Text;

namespace TokenVault.Packs;

// A report as text to paste (for example into a Discord help channel) or as a standalone HTML page to save. Neither
// includes local folder paths: only file names, fingerprints and findings.
public static class ScanReportText
{
    public static string ToText(ScanReport report)
    {
        var text = new StringBuilder();
        text.AppendLine($"Token Vault mod scan: {report.Title}");
        text.AppendLine($"{report.Finished:yyyy-MM-dd HH:mm} · {report.Headline}");
        text.AppendLine($"{report.Files.Count:N0} files: {report.Verified} verified, {report.Unknown} unknown, {report.Suspicious} suspicious, {report.Dangerous} dangerous" +
                        (report.Unreadable > 0 ? $", {report.Unreadable} couldn't be checked" : "") + ".");
        text.AppendLine(report.CheckedOnline ? "Checked against Modrinth." : report.OnlineProblem ?? "Not checked against Modrinth (offline scan).");
        foreach (string note in report.Notes) text.AppendLine("Note: " + note);
        text.AppendLine();
        foreach (var file in report.Files)
        {
            text.AppendLine($"[{file.VerdictLabel}] {file.DisplayName}{(file.ModVersion is null ? "" : " " + file.ModVersion)} ({Path.GetFileName(file.Path)})");
            if (file.Change != FileChange.None) text.AppendLine($"    {(file.Change == FileChange.New ? "New" : "Changed")} since the last check");
            if (file.Origin is { } origin) text.AppendLine($"    Modrinth: {origin.Title} {origin.Version} {origin.Page}");
            if (file.Comparison is { } comparison) text.AppendLine($"    Compared with {comparison.Title} {comparison.Version}: {comparison.Summary}");
            if (file.Sha512 is { } hash) text.AppendLine($"    SHA-512 {hash}");
            foreach (var finding in file.Findings.Where(f => f.Severity >= Severity.Low))
            {
                text.AppendLine($"    - {finding.SeverityLabel}: {finding.Title}");
                foreach (string evidence in finding.Evidence.Take(4)) text.AppendLine("        " + evidence);
            }
        }
        foreach (string removed in report.Removed) text.AppendLine($"[Removed] {removed} (was there at the last check)");
        if (report.Listed.Count > 0)
        {
            text.AppendLine();
            text.AppendLine("Files the pack downloads when installed:");
            foreach (var listed in report.Listed) text.AppendLine($"  {(listed.Trusted ? "ok" : "!!")} {listed.Path}: {listed.Detail}");
        }
        text.AppendLine();
        text.AppendLine(ScanReport.Disclaimer);
        return text.ToString();
    }

    public static string ToHtml(ScanReport report)
    {
        static string E(string? s) => WebUtility.HtmlEncode(s ?? "");
        static string Tone(Verdict v) => v switch
        {
            Verdict.Malware or Verdict.Dangerous => "bad", Verdict.Suspicious or Verdict.Unreadable => "warn", Verdict.Verified or Verdict.Trusted => "good", _ => "neutral"
        };
        var html = new StringBuilder();
        html.Append("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">");
        html.Append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">");
        html.Append($"<title>{E(report.Title)} · Token Vault</title><style>");
        html.Append("body{font:15px/1.5 system-ui,Segoe UI,sans-serif;max-width:900px;margin:32px auto;padding:0 20px;color:#1b2025;background:#f6f8f9}");
        html.Append("h1{font-size:24px;margin:0}h2{font-size:16px;margin:0}.muted{color:#5d6b76}.card{background:#fff;border:1px solid #dde3e7;border-radius:12px;padding:16px 18px;margin:12px 0}");
        html.Append(".tag{display:inline-block;border-radius:999px;padding:1px 10px;font-size:12px;font-weight:600;margin-right:8px}.bad{background:#fde3e5;color:#a1212d}");
        html.Append(".warn{background:#fff1dc;color:#8a5200}.good{background:#dcf5ea;color:#106a45}.neutral{background:#e9eef1;color:#3f4c56}");
        html.Append("code{font:12px ui-monospace,Consolas,monospace;word-break:break-all;color:#3f4c56}ul{padding-left:20px}li{margin:6px 0}.note{border-left:3px solid #c98a2a;padding-left:12px}");
        html.Append("</style></head><body>");
        html.Append($"<p class=\"muted\">Token Vault mod scan · {report.Finished:yyyy-MM-dd HH:mm}</p><h1>{E(report.Headline)}</h1>");
        html.Append($"<p>{E(report.Title)}: {report.Files.Count:N0} files · <b>{report.Verified}</b> verified · <b>{report.Unknown}</b> unknown · " +
                    $"<b>{report.Suspicious}</b> suspicious · <b>{report.Dangerous}</b> dangerous</p>");
        html.Append($"<p class=\"muted\">{E(report.CheckedOnline ? "Checked against Modrinth." : report.OnlineProblem ?? "Not checked against Modrinth (offline scan).")}</p>");
        html.Append($"<p class=\"note\">{E(ScanReport.Disclaimer)}</p>");
        foreach (string note in report.Notes) html.Append($"<p class=\"muted\">{E(note)}</p>");
        foreach (var file in report.Files)
        {
            html.Append($"<div class=\"card\"><span class=\"tag {Tone(file.Verdict)}\">{E(file.VerdictLabel)}</span><h2 style=\"display:inline\">{E(file.DisplayName)} {E(file.ModVersion)}</h2>");
            html.Append($"<p class=\"muted\">{E(Path.GetFileName(file.Path))} · {E(file.VerdictDetail)}</p>");
            if (file.Change != FileChange.None) html.Append($"<p><span class=\"tag warn\">{(file.Change == FileChange.New ? "New" : "Changed")}</span>since the last check</p>");
            if (file.Findings.Count > 0)
            {
                html.Append("<ul>");
                foreach (var f in file.Findings)
                {
                    html.Append($"<li><b>{E(f.Title)}</b> <span class=\"muted\">({E(f.SeverityLabel)})</span><br>{E(f.Explanation)}<br><i>{E(f.Advice)}</i>");
                    foreach (string evidence in f.Evidence) html.Append($"<br><code>{E(evidence)}</code>");
                    html.Append("</li>");
                }
                html.Append("</ul>");
            }
            if (file.Sha512 is { } hash) html.Append($"<p><code>SHA-512 {E(hash)}</code></p>");
            html.Append("</div>");
        }
        foreach (string removed in report.Removed) html.Append($"<div class=\"card\"><span class=\"tag neutral\">Removed</span>{E(removed)}</div>");
        if (report.Listed.Count > 0)
        {
            html.Append("<div class=\"card\"><h2>Files the pack downloads when installed</h2><ul>");
            foreach (var l in report.Listed) html.Append($"<li><span class=\"tag {(l.Trusted ? "good" : "warn")}\">{(l.Trusted ? "OK" : "Check")}</span>{E(l.Path)}<br><span class=\"muted\">{E(l.Detail)}</span></li>");
            html.Append("</ul></div>");
        }
        html.Append("</body></html>");
        return html.ToString();
    }
}
