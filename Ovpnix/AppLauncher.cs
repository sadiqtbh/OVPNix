using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;

namespace Ovpnix;

internal static class AppLauncher
{
	private static readonly string[] Chromium = new string[9] { "chrome", "msedge", "brave", "opera", "opera_gx", "vivaldi", "chromium", "yandex", "iridium" };

	private static string ProfileDir(string key)
	{
		string text = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ovpnix", "apps", key);
		Directory.CreateDirectory(text);
		return text;
	}

	public static (bool ok, string message) Launch(string exePath, int port, Action<string, string>? log)
	{
		if (!File.Exists(exePath) || !exePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
		{
			return (ok: false, message: "That program could not be found.");
		}
		string text = Path.GetFileNameWithoutExtension(exePath).ToLowerInvariant();
		string text2 = "";
		Dictionary<string, string> dictionary = new Dictionary<string, string>
		{
			["ALL_PROXY"] = $"socks5h://127.0.0.1:{port}",
			["HTTP_PROXY"] = $"http://127.0.0.1:{port}",
			["HTTPS_PROXY"] = $"http://127.0.0.1:{port}",
			["http_proxy"] = $"http://127.0.0.1:{port}",
			["https_proxy"] = $"http://127.0.0.1:{port}",
			["NO_PROXY"] = "localhost,127.0.0.1"
		};
		string item;
		if (Chromium.Contains(text))
		{
			string value = ProfileDir(text);
			text2 = $"--proxy-server=\"socks5://127.0.0.1:{port}\" --user-data-dir=\"{value}\" --no-first-run --no-default-browser-check --disable-quic --force-webrtc-ip-handling-policy=disable_non_proxied_udp";
			item = "Started with its own private profile, so it does not share logins with your normal browser.";
		}
		else if (text == "firefox")
		{
			string text3 = ProfileDir("firefox");
			StringBuilder stringBuilder = new StringBuilder();
			stringBuilder.AppendLine("user_pref(\"network.proxy.type\", 1);");
			stringBuilder.AppendLine("user_pref(\"network.proxy.socks\", \"127.0.0.1\");");
			StringBuilder stringBuilder2 = stringBuilder;
			StringBuilder.AppendInterpolatedStringHandler handler = new StringBuilder.AppendInterpolatedStringHandler(40, 1, stringBuilder2);
			handler.AppendLiteral("user_pref(\"network.proxy.socks_port\", ");
			handler.AppendFormatted(port);
			handler.AppendLiteral(");");
			stringBuilder2.AppendLine(ref handler);
			stringBuilder.AppendLine("user_pref(\"network.proxy.socks_version\", 5);");
			stringBuilder.AppendLine("user_pref(\"network.proxy.socks_remote_dns\", true);");
			stringBuilder.AppendLine("user_pref(\"network.proxy.no_proxies_on\", \"localhost, 127.0.0.1\");");
			stringBuilder.AppendLine("user_pref(\"network.http.http3.enable\", false);");
			stringBuilder.AppendLine("user_pref(\"media.peerconnection.ice.default_address_only\", true);");
			stringBuilder.AppendLine("user_pref(\"browser.shell.checkDefaultBrowser\", false);");
			File.WriteAllText(Path.Combine(text3, "user.js"), stringBuilder.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
			text2 = "-no-remote -profile \"" + text3 + "\"";
			item = "Started with its own private profile, so it does not share logins with your normal Firefox.";
		}
		else
		{
			item = $"Started. Programs without proxy support may ignore this. If it still shows your real address, set its proxy to SOCKS5 127.0.0.1 port {port}.";
		}
		try
		{
			ProcessStartInfo processStartInfo = new ProcessStartInfo("runas.exe")
			{
				UseShellExecute = false,
				CreateNoWindow = true
			};
			processStartInfo.ArgumentList.Add("/trustlevel:0x20000");
			processStartInfo.ArgumentList.Add("\"" + exePath + "\" " + text2);
			foreach (KeyValuePair<string, string> item2 in dictionary)
			{
				processStartInfo.Environment[item2.Key] = item2.Value;
			}
			using Process process = Process.Start(processStartInfo);
			if (process != null && (!process.WaitForExit(5000) || process.ExitCode == 0))
			{
				return (ok: true, message: item);
			}
			log?.Invoke("[Apps] Could not start the app with reduced rights. Starting it with the current rights.", "warn");
		}
		catch (Exception ex)
		{
			log?.Invoke("[Apps] Reduced-rights start failed: " + ex.Message, "warn");
		}
		try
		{
			ProcessStartInfo processStartInfo2 = new ProcessStartInfo(exePath, text2)
			{
				UseShellExecute = false,
				WorkingDirectory = (Path.GetDirectoryName(exePath) ?? "")
			};
			foreach (KeyValuePair<string, string> item3 in dictionary)
			{
				processStartInfo2.Environment[item3.Key] = item3.Value;
			}
			Process.Start(processStartInfo2);
			return (ok: true, message: item);
		}
		catch (Exception ex2)
		{
			return (ok: false, message: "Could not start the app: " + ex2.Message);
		}
	}
}
