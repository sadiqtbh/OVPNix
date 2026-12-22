using System;
using System.Text;

namespace Ovpnix;

internal sealed record UpstreamProxy(ProxyKind Kind, string Host, int Port, string? User, string? Pass)
{
	public bool HasAuth => !string.IsNullOrEmpty(User);

	public string BasicHeader => "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(User + ":" + Pass));

	public string Label => Kind.ToString().ToUpperInvariant() + " " + Host + ":" + Port;

	public static ProxyKind ParseKind(string? s)
	{
		switch ((s ?? "").Trim().ToLowerInvariant())
		{
		case "https":
			return ProxyKind.Https;
		case "socks5":
		case "socks":
		case "socks5h":
			return ProxyKind.Socks5;
		default:
			return ProxyKind.Http;
		}
	}
}
