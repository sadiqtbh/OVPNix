using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Ovpnix;

internal static class ProxyTester
{
	private static HttpClient MakeClient(UpstreamProxy? up)
	{
		SocketsHttpHandler socketsHttpHandler = new SocketsHttpHandler
		{
			UseCookies = false,
			AllowAutoRedirect = false,
			ConnectTimeout = TimeSpan.FromSeconds(10.0)
		};
		if (up != null)
		{
			string value = up.Kind switch
			{
				ProxyKind.Https => "https", 
				ProxyKind.Socks5 => "socks5", 
				_ => "http", 
			};
			socketsHttpHandler.UseProxy = true;
			socketsHttpHandler.Proxy = new WebProxy(new Uri($"{value}://{up.Host}:{up.Port}"))
			{
				Credentials = (up.HasAuth ? new NetworkCredential(up.User, up.Pass) : null)
			};
		}
		else
		{
			socketsHttpHandler.UseProxy = false;
		}
		HttpClient httpClient = new HttpClient(socketsHttpHandler);
		httpClient.Timeout = TimeSpan.FromSeconds(15.0);
		httpClient.DefaultRequestHeaders.UserAgent.ParseAdd("ovpnix-check/1.0");
		return httpClient;
	}

	private static async Task<string> GetAsync(UpstreamProxy? up, string url, CancellationToken ct)
	{
		using HttpClient c = MakeClient(up);
		using HttpResponseMessage resp = await c.GetAsync(url, ct);
		if (resp.StatusCode == HttpStatusCode.ProxyAuthenticationRequired)
		{
			throw new UnauthorizedAccessException("The proxy rejected the username or password (407).");
		}
		resp.EnsureSuccessStatusCode();
		return await resp.Content.ReadAsStringAsync(ct);
	}

	private static string? Prop(JsonElement e, string name)
	{
		if (!e.TryGetProperty(name, out var value))
		{
			return null;
		}
		if (value.ValueKind != JsonValueKind.String)
		{
			return value.ToString();
		}
		return value.GetString();
	}

	public static async Task<string?> ExitIpAsync(UpstreamProxy? up, CancellationToken ct)
	{
		using JsonDocument jsonDocument = JsonDocument.Parse(await GetAsync(up, "https://api.ipify.org?format=json", ct));
		return Prop(jsonDocument.RootElement, "ip");
	}

	public static async Task<Dictionary<string, object?>> RunAsync(UpstreamProxy up, CancellationToken ct)
	{
		Dictionary<string, object?> r = new Dictionary<string, object>
		{
			["label"] = up.Label,
			["kind"] = up.Kind.ToString().ToLowerInvariant(),
			["hasAuth"] = up.HasAuth,
			["reachable"] = false,
			["authOk"] = null,
			["http"] = false,
			["https"] = false,
			["udp"] = null,
			["remoteDns"] = null,
			["hidesIp"] = null
		};
		try
		{
			Stopwatch sw = Stopwatch.StartNew();
			using TcpClient tc = new TcpClient();
			using CancellationTokenSource to = CancellationTokenSource.CreateLinkedTokenSource(ct);
			to.CancelAfter(8000);
			await tc.ConnectAsync(up.Host, up.Port, to.Token);
			r["latencyMs"] = (int)Math.Max(1L, sw.ElapsedMilliseconds);
			r["reachable"] = true;
		}
		catch (Exception ex)
		{
			r["error"] = "Cannot reach " + up.Host + ":" + up.Port + ". " + ProxyEngine.ShortError(ex);
			return r;
		}
		string direct = null;
		try
		{
			direct = await ExitIpAsync(null, ct);
		}
		catch
		{
		}
		r["directIp"] = direct;
		string authError = null;
		try
		{
			Stopwatch sw = Stopwatch.StartNew();
			string json = await GetAsync(up, "http://ip-api.com/json?fields=status,message,country,countryCode,city,isp,query", ct);
			r["responseMs"] = (int)Math.Max(1L, sw.ElapsedMilliseconds);
			using JsonDocument jsonDocument = JsonDocument.Parse(json);
			JsonElement rootElement = jsonDocument.RootElement;
			if (Prop(rootElement, "status") == "success")
			{
				r["http"] = true;
				r["authOk"] = true;
				r["remoteDns"] = true;
				r["exitIp"] = Prop(rootElement, "query");
				r["country"] = Prop(rootElement, "country");
				r["countryCode"] = Prop(rootElement, "countryCode");
				r["city"] = Prop(rootElement, "city");
				r["isp"] = Prop(rootElement, "isp");
			}
		}
		catch (UnauthorizedAccessException ex2)
		{
			authError = ex2.Message;
		}
		catch (Exception ex3)
		{
			if (up.Kind == ProxyKind.Socks5 && ProxyEngine.ShortError(ex3).Contains("auth", StringComparison.OrdinalIgnoreCase))
			{
				authError = "The SOCKS5 proxy rejected the username or password.";
			}
			r["httpError"] = ProxyEngine.ShortError(ex3);
		}
		if (authError != null)
		{
			r["authOk"] = false;
			r["error"] = authError;
			return r;
		}
		try
		{
			string text = await ExitIpAsync(up, ct);
			r["https"] = text != null;
			r["authOk"] = true;
			if (text != null && (!r.TryGetValue("exitIp", out object value) || value == null))
			{
				r["exitIp"] = text;
			}
			if (text != null && r.TryGetValue("exitIp", out object value2) && value2 is string text2 && text2 != text)
			{
				r["exitIp"] = text;
			}
		}
		catch (UnauthorizedAccessException ex4)
		{
			r["authOk"] = false;
			r["error"] = ex4.Message;
			return r;
		}
		catch (Exception ex5)
		{
			r["httpsError"] = ProxyEngine.ShortError(ex5);
		}
		if (!(bool)r["http"] && !(bool)r["https"])
		{
			r["error"] = (r.TryGetValue("httpsError", out object value3) ? value3 : (r.TryGetValue("httpError", out object value4) ? value4 : "No test page could be loaded through this proxy.")) as string;
			return r;
		}
		if (r["exitIp"] is string text3 && direct != null)
		{
			r["hidesIp"] = text3 != direct;
		}
		if (up.Kind == ProxyKind.Socks5)
		{
			Dictionary<string, object?> dictionary = r;
			dictionary["udp"] = await CheckUdpAsync(up, ct);
		}
		return r;
	}

	private static async Task<bool> CheckUdpAsync(UpstreamProxy up, CancellationToken ct)
	{
		_ = 2;
		try
		{
			using TcpClient tc = new TcpClient();
			using CancellationTokenSource to = CancellationTokenSource.CreateLinkedTokenSource(ct);
			to.CancelAfter(6000);
			await tc.ConnectAsync(up.Host, up.Port, to.Token);
			NetworkStream st = tc.GetStream();
			await ProxyEngine.Socks5NegotiateAsync(st, up, to.Token);
			await ProxyEngine.Socks5CommandAsync(st, 3, "0.0.0.0", 0, to.Token);
			return true;
		}
		catch
		{
			return false;
		}
	}

	public static async Task<Dictionary<string, object?>> CheckGatewayAsync(int port, CancellationToken ct)
	{
		Dictionary<string, object?> r = new Dictionary<string, object> { ["ok"] = false };
		string direct = null;
		string via = null;
		try
		{
			direct = await ExitIpAsync(null, ct);
		}
		catch
		{
		}
		try
		{
			via = await ExitIpAsync(new UpstreamProxy(ProxyKind.Socks5, "127.0.0.1", port, null, null), ct);
		}
		catch (Exception ex)
		{
			r["error"] = ProxyEngine.ShortError(ex);
		}
		r["directIp"] = direct;
		r["tunnelIp"] = via;
		r["ok"] = via != null && direct != null && via != direct;
		if (via != null && direct != null && via == direct)
		{
			r["error"] = "The app tunnel is using your normal connection, not the VPN.";
		}
		return r;
	}
}
