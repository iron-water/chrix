// SPDX-License-Identifier: GPL-2.0-or-later
// Host -> guest HTTP/1.1 loopback fetch over vsock Control (zero host listening ports,
// strictly 127.0.0.1 inside guest, no redirects followed, bounded headers & body).
using System.Text;
using System.Text.RegularExpressions;

namespace Chrix.Product;

internal static class GuestHttp
{
    const int MaxBodyBytes = 32 * 1024;
    static readonly Regex PathRx = new(@"^/(?!/)[!-~]{0,2047}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    static readonly Regex TokenRx = new(@"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    static readonly Regex StatusRx = new(@"^HTTP/1\.[01] ([1-5][0-9]{2})(?: ([\x20-\x7e]*))?$", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    internal static Operation BuildOperation(int port, string path, string method, Dictionary<string, string>? headers, byte[] body, int timeout = 15)
    {
        if (port is < 1 or > 65535) throw new ArgumentException("guest HTTP port must be 1..65535");
        if (string.IsNullOrEmpty(path) || !PathRx.IsMatch(path) || path.Contains('#') || path.Contains('\\'))
            throw new ArgumentException("invalid relative guest HTTP path");
        method = method.ToUpperInvariant();
        if (method is not ("GET" or "HEAD" or "POST" or "PUT" or "DELETE"))
            throw new ArgumentException("unsupported HTTP method: " + method);
        if (body.Length > MaxBodyBytes) throw new ArgumentException("guest HTTP request body exceeds 32 KiB limit");
        if (method is "GET" or "HEAD" && body.Length != 0) throw new ArgumentException($"{method} request cannot have a body");
        if (timeout is < 1 or > 30) throw new ArgumentException("guest HTTP timeout must be 1..30 s");

        var sb = new StringBuilder();
        sb.Append(method).Append(' ').Append(path).Append(" HTTP/1.1\r\n");
        sb.Append("Host: 127.0.0.1:").Append(port).Append("\r\n");
        sb.Append("Connection: close\r\n");
        if (headers != null)
        {
            foreach (var (k, v) in headers)
            {
                if (!TokenRx.IsMatch(k) || v.Any(c => c < 0x20 && c != '\t' || c == 0x7f))
                    throw new ArgumentException("invalid guest HTTP header");
                string lk = k.ToLowerInvariant();
                if (lk is "host" or "connection" or "content-length" or "transfer-encoding") continue;
                sb.Append(k).Append(": ").Append(v).Append("\r\n");
            }
        }
        if (body.Length > 0 || method is "POST" or "PUT")
            sb.Append("Content-Length: ").Append(body.Length).Append("\r\n");
        sb.Append("\r\n");
        byte[] head = Encoding.Latin1.GetBytes(sb.ToString());
        byte[] req = new byte[head.Length + body.Length];
        head.CopyTo(req, 0);
        body.CopyTo(req, head.Length);
        if (req.Length > 49152) throw new ArgumentException("guest HTTP request frame too large");
        return new Operation("guest-http", port.ToString(), Convert.ToBase64String(req), timeout);
    }

    internal static object ParseResponse(byte[] raw, string method)
    {
        var (status, statusText, headers, body) = Read(raw, method);
        return new
        {
            status,
            statusText,
            headers,
            bodyBase64 = Convert.ToBase64String(body),
            bodyText = Encoding.UTF8.GetString(body),
        };
    }

    // Same framing rules as ParseResponse without the anonymous-object allocation, for internal
    // callers (the resident Cloud Files helper answers dozens of requests per Explorer folder).
    internal static (int Status, string StatusText, Dictionary<string, string> Headers, byte[] Body) Read(byte[] raw, string method)
    {
        int end = raw.AsSpan().IndexOf("\r\n\r\n"u8);
        if (end < 0 || end > 8192) throw new InvalidDataException("malformed guest HTTP response headers");
        string[] lines = Encoding.Latin1.GetString(raw, 0, end).Split("\r\n");
        var sm = StatusRx.Match(lines[0]);
        if (!sm.Success) throw new InvalidDataException("unsupported guest HTTP status line: " + lines[0]);
        int status = int.Parse(sm.Groups[1].Value);
        string statusText = sm.Groups[2].Value;
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string? te = null, cl = null;
        for (int i = 1; i < lines.Length; i++)
        {
            int colon = lines[i].IndexOf(':');
            if (colon <= 0) throw new InvalidDataException("malformed guest HTTP header line");
            string key = lines[i][..colon].Trim();
            string val = lines[i][(colon + 1)..].Trim();
            if (!TokenRx.IsMatch(key) || val.Any(c => c < 0x20 && c != '\t' || c == 0x7f))
                throw new InvalidDataException("invalid guest HTTP header field");
            string lk = key.ToLowerInvariant();
            if (lk is "set-cookie" or "set-cookie2") continue;
            if (lk == "transfer-encoding") { if (te != null) throw new InvalidDataException("duplicate transfer-encoding"); te = val; }
            else if (lk == "content-length") { if (cl != null) throw new InvalidDataException("duplicate content-length"); cl = val; }
            headers[lk] = headers.TryGetValue(lk, out var prev) ? prev + ", " + val : val;
        }
        if (te != null && cl != null) throw new InvalidDataException("ambiguous guest HTTP response framing");
        byte[] body = raw[(end + 4)..];
        if (method.Equals("HEAD", StringComparison.OrdinalIgnoreCase) || status is 204 or 205 or 304)
        {
            if (body.Length != 0) throw new InvalidDataException("unexpected body on no-body response");
        }
        else if (te != null)
        {
            if (!te.Equals("chunked", StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("unsupported transfer-encoding");
            using var ms = new MemoryStream();
            int pos = 0;
            while (true)
            {
                int crlf = body.AsSpan(pos).IndexOf("\r\n"u8);
                if (crlf <= 0 || crlf > 16) throw new InvalidDataException("malformed chunk length");
                string hex = Encoding.ASCII.GetString(body, pos, crlf).Split(';')[0].Trim();
                if (!int.TryParse(hex, System.Globalization.NumberStyles.HexNumber, null, out int n) || n < 0)
                    throw new InvalidDataException("invalid chunk size");
                pos += crlf + 2;
                if (n == 0) break;
                if (pos + n + 2 > body.Length || body[pos + n] != '\r' || body[pos + n + 1] != '\n')
                    throw new InvalidDataException("truncated chunk");
                ms.Write(body, pos, n);
                pos += n + 2;
            }
            body = ms.ToArray();
            headers.Remove("transfer-encoding");
            headers["content-length"] = body.Length.ToString();
        }
        else if (cl != null)
        {
            if (!int.TryParse(cl, out int expected) || expected < 0 || body.Length != expected)
                throw new InvalidDataException("guest HTTP content-length mismatch");
        }
        return (status, statusText, headers, body);
    }
}
