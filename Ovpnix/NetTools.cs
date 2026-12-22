using System;
using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace Ovpnix;

internal static class NetTools
{
	public static async Task<int> PingAsync(string host, int port, bool tcp)
	{
		if (string.IsNullOrWhiteSpace(host))
		{
			return -1;
		}
		try
		{
			using Ping ping = new Ping();
			long best = -1L;
			for (int i = 0; i < 3; i++)
			{
				PingReply pingReply = await ping.SendPingAsync(host, 1500);
				if (pingReply.Status == IPStatus.Success && (best < 0 || pingReply.RoundtripTime < best))
				{
					best = pingReply.RoundtripTime;
				}
			}
			if (best >= 0)
			{
				return (int)Math.Max(1L, best);
			}
		}
		catch
		{
		}
		if (tcp && port > 0)
		{
			try
			{
				Stopwatch sw = Stopwatch.StartNew();
				using TcpClient c = new TcpClient();
				Task t = c.ConnectAsync(host, port);
				if (await Task.WhenAny(t, Task.Delay(2500)) == t && c.Connected)
				{
					return (int)Math.Max(1L, sw.ElapsedMilliseconds);
				}
			}
			catch
			{
			}
		}
		return -1;
	}

	public static string? CurrentSsid()
	{
		try
		{
			using Process process = Process.Start(new ProcessStartInfo("netsh", "wlan show interfaces")
			{
				RedirectStandardOutput = true,
				UseShellExecute = false,
				CreateNoWindow = true
			});
			if (process == null)
			{
				return null;
			}
			string text = process.StandardOutput.ReadToEnd();
			if (!process.WaitForExit(4000))
			{
				try
				{
					process.Kill();
				}
				catch
				{
				}
				return null;
			}
			bool flag = false;
			string text2 = null;
			string[] array = text.Split('\n');
			foreach (string input in array)
			{
				Match match = Regex.Match(input, "^\\s*(State|Status)\\s*:\\s*(.+?)\\s*$", RegexOptions.IgnoreCase);
				if (match.Success)
				{
					flag = match.Groups[2].Value.Equals("connected", StringComparison.OrdinalIgnoreCase);
				}
				Match match2 = Regex.Match(input, "^\\s*SSID\\s*:\\s*(.+?)\\s*$");
				if (match2.Success && text2 == null)
				{
					text2 = match2.Groups[1].Value;
				}
			}
			return flag ? text2 : null;
		}
		catch
		{
			return null;
		}
	}
}
