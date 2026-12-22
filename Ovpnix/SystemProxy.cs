using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace Ovpnix;

internal static class SystemProxy
{
	private const string InetKey = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

	private const string BackupKey = "Software\\ovpnix\\ProxyBackup";

	private static readonly string[] Names = new string[4] { "ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL" };

	[DllImport("wininet.dll", SetLastError = true)]
	private static extern bool InternetSetOption(nint hInternet, int option, nint buffer, int length);

	private static void Notify()
	{
		InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0);
		InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0);
	}

	private static string LocalOverride(bool bypassLocal)
	{
		if (!bypassLocal)
		{
			return "";
		}
		List<string> list = new List<string> { "<local>", "localhost", "127.*", "10.*", "192.168.*", "169.254.*" };
		for (int i = 16; i <= 31; i++)
		{
			list.Add("172." + i + ".*");
		}
		return string.Join(";", list);
	}

	public static void Enable(int port, bool bypassLocal)
	{
		using RegistryKey registryKey2 = Registry.CurrentUser.CreateSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings");
		using RegistryKey registryKey = Registry.CurrentUser.CreateSubKey("Software\\ovpnix\\ProxyBackup");
		string value = "127.0.0.1:" + port;
		if (registryKey.GetValue("Saved") == null)
		{
			string[] names = Names;
			foreach (string text in names)
			{
				object value2 = registryKey2.GetValue(text);
				if (value2 == null)
				{
					registryKey.SetValue("Has" + text, 0, RegistryValueKind.DWord);
					continue;
				}
				registryKey.SetValue("Has" + text, 1, RegistryValueKind.DWord);
				registryKey.SetValue("Val" + text, value2, registryKey2.GetValueKind(text));
			}
			registryKey.SetValue("Saved", 1, RegistryValueKind.DWord);
		}
		registryKey.SetValue("Ours", value, RegistryValueKind.String);
		registryKey2.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
		registryKey2.SetValue("ProxyServer", value, RegistryValueKind.String);
		registryKey2.SetValue("ProxyOverride", LocalOverride(bypassLocal), RegistryValueKind.String);
		registryKey2.DeleteValue("AutoConfigURL", throwOnMissingValue: false);
		Notify();
	}

	public static void Restore()
	{
		try
		{
			using RegistryKey registryKey = Registry.CurrentUser.OpenSubKey("Software\\ovpnix\\ProxyBackup");
			if (registryKey == null)
			{
				return;
			}
			using RegistryKey registryKey2 = Registry.CurrentUser.CreateSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings");
			if (!(registryKey.GetValue("Ours") is string b) || !string.Equals(registryKey2.GetValue("ProxyServer") as string, b, StringComparison.OrdinalIgnoreCase) || registryKey.GetValue("Saved") == null)
			{
				return;
			}
			string[] names = Names;
			foreach (string text in names)
			{
				if ((registryKey.GetValue("Has" + text) as int?).GetValueOrDefault() == 1)
				{
					object value = registryKey.GetValue("Val" + text);
					if (value != null)
					{
						registryKey2.SetValue(text, value, registryKey.GetValueKind("Val" + text));
					}
				}
				else
				{
					registryKey2.DeleteValue(text, throwOnMissingValue: false);
				}
			}
			Notify();
		}
		catch
		{
		}
		finally
		{
			try
			{
				Registry.CurrentUser.DeleteSubKeyTree("Software\\ovpnix\\ProxyBackup", throwOnMissingSubKey: false);
			}
			catch
			{
			}
		}
	}

	public static void RecoverIfStale()
	{
		Restore();
	}
}
