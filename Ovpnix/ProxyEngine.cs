using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Ovpnix;

internal sealed class ProxyEngine : IDisposable
{
	private readonly UpstreamProxy? _up;

	private readonly Func<int>? _ifIndex;

	private readonly string[] _dns;

	private readonly Action<string, string>? _log;

	private readonly CancellationTokenSource _cts = new CancellationTokenSource();

	private TcpListener? _listener;

	private int _failLogged;

	private long _active;

	public long Connections;

	public int Port { get; private set; }

	public long Active => Interlocked.Read(ref _active);

	public UpstreamProxy? Upstream => _up;

	public ProxyEngine(UpstreamProxy? up, Func<int>? forcedInterface = null, string[]? dnsServers = null, Action<string, string>? log = null)
	{
		_up = up;
		_ifIndex = forcedInterface;
		_dns = ((dnsServers != null && dnsServers.Length > 0) ? dnsServers : new string[2] { "1.1.1.1", "8.8.8.8" });
		_log = log;
	}

	public void Start(int preferredPort)
	{
		TcpListener tcpListener;
		try
		{
			tcpListener = new TcpListener(IPAddress.Loopback, preferredPort);
			tcpListener.Start(128);
		}
		catch (SocketException)
		{
			tcpListener = new TcpListener(IPAddress.Loopback, 0);
			tcpListener.Start(128);
		}
		_listener = tcpListener;
		Port = ((IPEndPoint)tcpListener.LocalEndpoint).Port;
		Task.Run((Func<Task?>)AcceptLoopAsync);
	}

	public void Dispose()
	{
		try
		{
			_cts.Cancel();
		}
		catch
		{
		}
		try
		{
			_listener?.Stop();
		}
		catch
		{
		}
	}

	private async Task AcceptLoopAsync()
	{
		while (!_cts.IsCancellationRequested)
		{
			TcpClient c;
			try
			{
				c = await _listener.AcceptTcpClientAsync(_cts.Token);
			}
			catch
			{
				break;
			}
			Task.Run(() => HandleAsync(c));
		}
	}

	private void Fail(string what, Exception ex)
	{
		if (Interlocked.Increment(ref _failLogged) <= 12)
		{
			_log?.Invoke("[Proxy] " + what + ": " + ShortError(ex), "warn");
		}
	}

	internal static string ShortError(Exception ex)
	{
		Exception ex2 = ex;
		while (true)
		{
			bool flag = ex2.InnerException != null;
			if (flag)
			{
				bool flag2 = ((ex2 is AggregateException || ex2 is HttpRequestException) ? true : false);
				flag = flag2;
			}
			if (!flag)
			{
				break;
			}
			ex2 = ex2.InnerException;
		}
		if (ex2.Message.Length <= 160)
		{
			return ex2.Message;
		}
		return ex2.Message.Substring(0, 160);
	}

	private async Task HandleAsync(TcpClient client)
	{
		Interlocked.Increment(ref _active);
		Interlocked.Increment(ref Connections);
		Stream remote = null;
		try
		{
			using (client)
			{
				client.NoDelay = true;
				Stream cs = client.GetStream();
				using CancellationTokenSource hs = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
				hs.CancelAfter(TimeSpan.FromSeconds(25.0));
				byte[] first = new byte[1];
				if (await cs.ReadAsync(first, hs.Token) == 0)
				{
					return;
				}
				byte[] leftover = Array.Empty<byte>();
				if (first[0] != 5)
				{
					(remote, leftover) = await HttpClientAsync(cs, first[0], hs.Token);
				}
				else
				{
					remote = await Socks5ClientAsync(cs, hs.Token);
				}
				if (remote == null)
				{
					return;
				}
				if (leftover.Length != 0)
				{
					await remote.WriteAsync(leftover, _cts.Token);
				}
				await PipeAsync(cs, remote, _cts.Token);
			}
		}
		catch (OperationCanceledException)
		{
		}
		catch (Exception ex2)
		{
			Fail("Connection failed", ex2);
		}
		finally
		{
			try
			{
				remote?.Dispose();
			}
			catch
			{
			}
			Interlocked.Decrement(ref _active);
		}
	}

	private static async Task PipeAsync(Stream a, Stream b, CancellationToken ct)
	{
		Task t1 = a.CopyToAsync(b, 81920, ct);
		Task t2 = b.CopyToAsync(a, 81920, ct);
		try
		{
			await Task.WhenAny(t1, t2);
		}
		catch
		{
		}
		try
		{
			b.Dispose();
		}
		catch
		{
		}
		try
		{
			a.Dispose();
		}
		catch
		{
		}
		try
		{
			await Task.WhenAll(t1, t2);
		}
		catch
		{
		}
	}

	private static async Task ReadExactAsync(Stream s, byte[] buf, int count, CancellationToken ct)
	{
		int num;
		for (int i = 0; i < count; i += num)
		{
			num = await s.ReadAsync(buf.AsMemory(i, count - i), ct);
			if (num == 0)
			{
				throw new EndOfStreamException("Connection closed.");
			}
		}
	}

	private async Task<Stream?> Socks5ClientAsync(Stream cs, CancellationToken ct)
	{
		byte[] b = new byte[262];
		await ReadExactAsync(cs, b, 1, ct);
		await ReadExactAsync(cs, b, b[0], ct);
		await cs.WriteAsync(new byte[2] { 5, 0 }, ct);
		await ReadExactAsync(cs, b, 4, ct);
		byte cmd = b[1];
		string host;
		switch (b[3])
		{
		case 1:
			await ReadExactAsync(cs, b, 4, ct);
			host = new IPAddress(b.AsSpan(0, 4)).ToString();
			break;
		case 3:
		{
			await ReadExactAsync(cs, b, 1, ct);
			int len = b[0];
			await ReadExactAsync(cs, b, len, ct);
			host = Encoding.ASCII.GetString(b, 0, len);
			break;
		}
		case 4:
			await ReadExactAsync(cs, b, 16, ct);
			host = new IPAddress(b.AsSpan(0, 16)).ToString();
			break;
		default:
			await cs.WriteAsync(new byte[10] { 5, 8, 0, 1, 0, 0, 0, 0, 0, 0 }, ct);
			return null;
		}
		await ReadExactAsync(cs, b, 2, ct);
		int port = (b[0] << 8) | b[1];
		if (cmd != 1)
		{
			await cs.WriteAsync(new byte[10] { 5, 7, 0, 1, 0, 0, 0, 0, 0, 0 }, ct);
			return null;
		}
		try
		{
			Stream remote = await DialAsync(host, port, ct);
			await cs.WriteAsync(new byte[10] { 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 }, ct);
			return remote;
		}
		catch (Exception ex)
		{
			Fail("Could not reach " + host + ":" + port, ex);
			await cs.WriteAsync(new byte[10] { 5, 4, 0, 1, 0, 0, 0, 0, 0, 0 }, ct);
			return null;
		}
	}

	private static int IndexOfHeaderEnd(byte[] buf, int n)
	{
		for (int i = 3; i < n; i++)
		{
			if (buf[i] == 10 && buf[i - 1] == 13 && buf[i - 2] == 10 && buf[i - 3] == 13)
			{
				return i - 3;
			}
		}
		return -1;
	}

	internal static async Task<(string header, byte[] leftover)> ReadHeaderAsync(Stream s, byte[]? prefix, CancellationToken ct)
	{
		byte[] buf = new byte[65536];
		int i = 0;
		if (prefix != null)
		{
			Buffer.BlockCopy(prefix, 0, buf, 0, prefix.Length);
			i = prefix.Length;
		}
		while (true)
		{
			int num = IndexOfHeaderEnd(buf, i);
			if (num >= 0)
			{
				return (header: Encoding.Latin1.GetString(buf, 0, num), leftover: buf[(num + 4)..i]);
			}
			if (i == buf.Length)
			{
				throw new InvalidDataException("HTTP header too large.");
			}
			int num2 = await s.ReadAsync(buf.AsMemory(i), ct);
			if (num2 == 0)
			{
				break;
			}
			i += num2;
		}
		throw new EndOfStreamException("Connection closed.");
	}

	private static async Task SendTextAsync(Stream s, string text, CancellationToken ct)
	{
		await s.WriteAsync(Encoding.Latin1.GetBytes(text), ct);
	}

	private async Task<(Stream?, byte[])> HttpClientAsync(Stream cs, byte firstByte, CancellationToken ct)
	{
		(string, byte[]) tuple = await ReadHeaderAsync(cs, new byte[1] { firstByte }, ct);
		string item = tuple.Item1;
		byte[] leftover = tuple.Item2;
		string[] lines = item.Split("\r\n");
		string[] parts = lines[0].Split(' ');
		if (parts.Length < 3)
		{
			await SendTextAsync(cs, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n", ct);
			return (null, leftover);
		}
		string method = parts[0];
		string target = parts[1];
		if (method.Equals("CONNECT", StringComparison.OrdinalIgnoreCase))
		{
			if (!TrySplitHostPort(target, 443, out string host, out int port))
			{
				await SendTextAsync(cs, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n", ct);
				return (null, leftover);
			}
			try
			{
				Stream remote = await DialAsync(host, port, ct);
				await SendTextAsync(cs, "HTTP/1.1 200 Connection Established\r\n\r\n", ct);
				return (remote, leftover);
			}
			catch (Exception ex)
			{
				Fail("Could not reach " + host + ":" + port, ex);
				await SendTextAsync(cs, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n", ct);
				return (null, leftover);
			}
		}
		if (!Uri.TryCreate(target, UriKind.Absolute, out Uri uri) || uri.Scheme != Uri.UriSchemeHttp)
		{
			await SendTextAsync(cs, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\nThis is a proxy port, not a web server.", ct);
			return (null, leftover);
		}
		StringBuilder sb = new StringBuilder();
		UpstreamProxy up = _up;
		bool flag;
		if ((object)up != null)
		{
			ProxyKind kind = up.Kind;
			if ((uint)kind <= 1u)
			{
				flag = true;
				goto IL_0508;
			}
		}
		flag = false;
		goto IL_0508;
		IL_0508:
		bool flag2 = flag;
		sb.Append(method).Append(' ').Append(flag2 ? target : uri.PathAndQuery)
			.Append(' ')
			.Append(parts[2])
			.Append("\r\n");
		for (int i = 1; i < lines.Length; i++)
		{
			string text = lines[i];
			if (!text.StartsWith("proxy-connection:", StringComparison.OrdinalIgnoreCase) && !text.StartsWith("proxy-authorization:", StringComparison.OrdinalIgnoreCase) && !text.StartsWith("connection:", StringComparison.OrdinalIgnoreCase) && !text.StartsWith("keep-alive:", StringComparison.OrdinalIgnoreCase))
			{
				sb.Append(text).Append("\r\n");
			}
		}
		if (flag2 && _up.HasAuth)
		{
			sb.Append("Proxy-Authorization: ").Append(_up.BasicHeader).Append("\r\n");
		}
		sb.Append("Connection: close\r\n\r\n");
		try
		{
			Stream stream = ((!flag2) ? (await DialAsync(uri.Host, uri.Port, ct)) : (await OpenUpstreamAsync(ct)));
			Stream remote = stream;
			await SendTextAsync(remote, sb.ToString(), ct);
			return (remote, leftover);
		}
		catch (Exception ex2)
		{
			Fail("Could not reach " + uri.Host, ex2);
			await SendTextAsync(cs, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n", ct);
			return (null, leftover);
		}
	}

	internal static bool TrySplitHostPort(string s, int defPort, out string host, out int port)
	{
		host = s;
		port = defPort;
		if (s.StartsWith('['))
		{
			int num = s.IndexOf(']');
			if (num < 0)
			{
				return false;
			}
			host = s.Substring(1, num - 1);
			if (num + 1 < s.Length && s[num + 1] == ':')
			{
				string text = s;
				int num2 = num + 2;
				return int.TryParse(text.Substring(num2, text.Length - num2), out port);
			}
			return true;
		}
		int num3 = s.LastIndexOf(':');
		if (num3 > 0 && s.IndexOf(':') == num3)
		{
			host = s.Substring(0, num3);
			string text = s;
			int num2 = num3 + 1;
			if (int.TryParse(text.Substring(num2, text.Length - num2), out port) && port > 0)
			{
				return port < 65536;
			}
			return false;
		}
		return s.Length > 0;
	}

	internal static void BindInterface(Socket s, int ifIndex)
	{
		if (ifIndex > 0 && OperatingSystem.IsWindows())
		{
			s.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31, IPAddress.HostToNetworkOrder(ifIndex));
		}
	}

	private async Task<Stream> DialDirectAsync(string host, int port, int ifIndex, CancellationToken ct)
	{
		IPAddress iPAddress = await ResolveAsync(host, ifIndex, ct);
		Socket s = new Socket(iPAddress.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
		{
			NoDelay = true
		};
		try
		{
			if (iPAddress.AddressFamily == AddressFamily.InterNetwork)
			{
				BindInterface(s, ifIndex);
			}
			await s.ConnectAsync(iPAddress, port, ct);
			return new NetworkStream(s, ownsSocket: true);
		}
		catch
		{
			s.Dispose();
			throw;
		}
	}

	private async Task<Stream> OpenUpstreamAsync(CancellationToken ct)
	{
		int ifIndex = _ifIndex?.Invoke() ?? 0;
		Stream st = await DialDirectAsync(_up.Host, _up.Port, ifIndex, ct);
		if (_up.Kind == ProxyKind.Https)
		{
			try
			{
				SslStream ssl = new SslStream(st, leaveInnerStreamOpen: false);
				await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
				{
					TargetHost = _up.Host
				}, ct);
				st = ssl;
			}
			catch
			{
				st.Dispose();
				throw;
			}
		}
		return st;
	}

	private async Task<Stream> DialAsync(string host, int port, CancellationToken ct)
	{
		int ifIndex = _ifIndex?.Invoke() ?? 0;
		if (_up == null)
		{
			return await DialDirectAsync(host, port, ifIndex, ct);
		}
		Stream st = await OpenUpstreamAsync(ct);
		try
		{
			if (_up.Kind != ProxyKind.Socks5)
			{
				await HttpConnectAsync(st, _up, host, port, ct);
			}
			else
			{
				await Socks5NegotiateAsync(st, _up, ct);
				await Socks5CommandAsync(st, 1, host, port, ct);
			}
			return st;
		}
		catch
		{
			st.Dispose();
			throw;
		}
	}

	internal static async Task HttpConnectAsync(Stream st, UpstreamProxy up, string host, int port, CancellationToken ct)
	{
		string hp = (host.Contains(':') ? ("[" + host + "]:" + port) : (host + ":" + port));
		StringBuilder stringBuilder = new StringBuilder();
		stringBuilder.Append("CONNECT ").Append(hp).Append(" HTTP/1.1\r\nHost: ")
			.Append(hp)
			.Append("\r\n");
		if (up.HasAuth)
		{
			stringBuilder.Append("Proxy-Authorization: ").Append(up.BasicHeader).Append("\r\n");
		}
		stringBuilder.Append("Proxy-Connection: keep-alive\r\n\r\n");
		await SendTextAsync(st, stringBuilder.ToString(), ct);
		string text = (await ReadHeaderAsync(st, null, ct)).Item1.Split("\r\n")[0];
		string[] array = text.Split(' ');
		int result;
		switch ((array.Length > 1 && int.TryParse(array[1], out result)) ? result : 0)
		{
		case 200:
			break;
		case 407:
			throw new UnauthorizedAccessException("The proxy rejected the username or password (407).");
		case 403:
			throw new InvalidOperationException("The proxy refused to open " + hp + " (403 Forbidden).");
		default:
			throw new InvalidOperationException("The proxy answered: " + text);
		}
	}

	internal static async Task Socks5NegotiateAsync(Stream st, UpstreamProxy up, CancellationToken ct)
	{
		byte[] array = ((!up.HasAuth) ? new byte[3] { 5, 1, 0 } : new byte[4] { 5, 2, 0, 2 });
		await st.WriteAsync(array, ct);
		byte[] r = new byte[2];
		await ReadExactAsync(st, r, 2, ct);
		if (r[0] != 5)
		{
			throw new InvalidDataException("That server is not a SOCKS5 proxy.");
		}
		if (r[1] == byte.MaxValue)
		{
			throw new UnauthorizedAccessException(up.HasAuth ? "The SOCKS5 proxy accepts none of our login methods." : "This SOCKS5 proxy needs a username and password.");
		}
		if (r[1] == 2)
		{
			byte[] bytes = Encoding.UTF8.GetBytes(up.User ?? "");
			byte[] bytes2 = Encoding.UTF8.GetBytes(up.Pass ?? "");
			if (bytes.Length > 255 || bytes2.Length > 255)
			{
				throw new InvalidDataException("Username or password is too long for SOCKS5.");
			}
			byte[] array2 = new byte[3 + bytes.Length + bytes2.Length];
			array2[0] = 1;
			array2[1] = (byte)bytes.Length;
			bytes.CopyTo(array2, 2);
			array2[2 + bytes.Length] = (byte)bytes2.Length;
			bytes2.CopyTo(array2, 3 + bytes.Length);
			await st.WriteAsync(array2, ct);
			await ReadExactAsync(st, r, 2, ct);
			if (r[1] != 0)
			{
				throw new UnauthorizedAccessException("The SOCKS5 proxy rejected the username or password.");
			}
		}
	}

	internal static async Task Socks5CommandAsync(Stream st, byte cmd, string host, int port, CancellationToken ct)
	{
		List<byte> list = new List<byte> { 5, cmd, 0 };
		if (IPAddress.TryParse(host, out IPAddress address))
		{
			list.Add((byte)((address.AddressFamily == AddressFamily.InterNetwork) ? 1 : 4));
			list.AddRange(address.GetAddressBytes());
		}
		else
		{
			byte[] bytes = Encoding.ASCII.GetBytes(host);
			if (bytes.Length > 255)
			{
				throw new InvalidDataException("Host name is too long.");
			}
			list.Add(3);
			list.Add((byte)bytes.Length);
			list.AddRange(bytes);
		}
		list.Add((byte)(port >> 8));
		list.Add((byte)port);
		await st.WriteAsync(list.ToArray(), ct);
		byte[] head = new byte[4];
		await ReadExactAsync(st, head, 4, ct);
		if (head[1] != 0)
		{
			throw new InvalidOperationException("The SOCKS5 proxy replied: " + head[1] switch
			{
				1 => "general failure", 
				2 => "not allowed by the proxy's rules", 
				3 => "network unreachable", 
				4 => "host unreachable", 
				5 => "connection refused", 
				6 => "TTL expired", 
				7 => "command not supported", 
				8 => "address type not supported", 
				_ => "error " + head[1], 
			} + ".");
		}
		int num = ((head[3] == 1) ? 4 : ((head[3] == 4) ? 16 : 0));
		if (head[3] == 3)
		{
			byte[] i = new byte[1];
			await ReadExactAsync(st, i, 1, ct);
			num = i[0];
		}
		byte[] array = new byte[num + 2];
		await ReadExactAsync(st, array, array.Length, ct);
	}

	private async Task<IPAddress> ResolveAsync(string host, int ifIndex, CancellationToken ct)
	{
		if (IPAddress.TryParse(host, out IPAddress address))
		{
			return address;
		}
		if (ifIndex > 0)
		{
			string[] dns = _dns;
			foreach (string server in dns)
			{
				try
				{
					IPAddress iPAddress = await DnsQueryAsync(host, server, ifIndex, ct);
					if (iPAddress != null)
					{
						return iPAddress;
					}
				}
				catch (OperationCanceledException) when (ct.IsCancellationRequested)
				{
					throw;
				}
				catch
				{
				}
			}
			throw new SocketException(11001);
		}
		IPAddress[] source = await Dns.GetHostAddressesAsync(host, ct);
		return source.FirstOrDefault((IPAddress a) => a.AddressFamily == AddressFamily.InterNetwork) ?? source.First();
	}

	internal static async Task<IPAddress?> DnsQueryAsync(string host, string server, int ifIndex, CancellationToken ct)
	{
		using (Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
		{
			BindInterface(s, ifIndex);
			ushort id = (ushort)Random.Shared.Next(65536);
			List<byte> list = new List<byte>
			{
				(byte)(id >> 8),
				(byte)id,
				1,
				0,
				0,
				1,
				0,
				0,
				0,
				0,
				0,
				0
			};
			string[] array = host.TrimEnd('.').Split('.');
			foreach (string s2 in array)
			{
				byte[] bytes = Encoding.ASCII.GetBytes(s2);
				list.Add((byte)bytes.Length);
				list.AddRange(bytes);
			}
			list.Add(0);
			list.AddRange(new byte[4] { 0, 1, 0, 1 });
			IPEndPoint ep = new IPEndPoint(IPAddress.Parse(server), 53);
			using CancellationTokenSource to = CancellationTokenSource.CreateLinkedTokenSource(ct);
			to.CancelAfter(3000);
			await s.SendToAsync(list.ToArray(), SocketFlags.None, ep, to.Token);
			byte[] buf = new byte[1500];
			int receivedBytes = (await s.ReceiveFromAsync(buf, SocketFlags.None, ep, to.Token)).ReceivedBytes;
			if (receivedBytes < 12 || buf[0] != (byte)(id >> 8) || buf[1] != (byte)id || (buf[3] & 0xFu) != 0)
			{
				return null;
			}
			int num = (buf[4] << 8) | buf[5];
			int num2 = (buf[6] << 8) | buf[7];
			int num3 = 12;
			for (int j = 0; j < num; j++)
			{
				num3 = SkipName(buf, num3) + 4;
			}
			for (int k = 0; k < num2; k++)
			{
				if (num3 + 10 > receivedBytes)
				{
					break;
				}
				num3 = SkipName(buf, num3);
				int num4 = (buf[num3] << 8) | buf[num3 + 1];
				int num5 = (buf[num3 + 8] << 8) | buf[num3 + 9];
				num3 += 10;
				if (num4 == 1 && num5 == 4 && num3 + 4 <= receivedBytes)
				{
					return new IPAddress(buf.AsSpan(num3, 4));
				}
				num3 += num5;
			}
			return null;
		}
		static int SkipName(byte[] b, int p)
		{
			while (p < b.Length)
			{
				if ((b[p] & 0xC0) == 192)
				{
					return p + 2;
				}
				if (b[p] == 0)
				{
					return p + 1;
				}
				p += b[p] + 1;
			}
			return p;
		}
	}
}
