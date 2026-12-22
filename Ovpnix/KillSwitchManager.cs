using System;
using System.Diagnostics;
using System.IO;

namespace Ovpnix;

public static class KillSwitchManager
{
	private const string RulePrefix = "Ovpnix-KS-";

	private static bool _isActive;

	private static bool _ipv6Shield;

	public static bool IsActive => _isActive;

	public static bool Ipv6ShieldActive => _ipv6Shield;

	public static void EnableLockdown(string? vpnServerIp = null)
	{
		try
		{
			Disable();
			RunNetsh("advfirewall firewall add rule name=\"Ovpnix-KS-Loopback\" dir=out action=allow remoteip=127.0.0.1,::1");
			RunNetsh("advfirewall firewall add rule name=\"Ovpnix-KS-LAN\" dir=out action=allow remoteip=localsubnet");
			RunNetsh("advfirewall firewall add rule name=\"Ovpnix-KS-DHCP\" dir=out action=allow protocol=udp localport=68 remoteport=67");
			string baseDirectory = AppDomain.CurrentDomain.BaseDirectory;
			string text = Path.Combine(baseDirectory, "bin", "openvpn.exe");
			if (!File.Exists(text))
			{
				text = Path.Combine(baseDirectory, "openvpn.exe");
			}
			if (File.Exists(text))
			{
				RunNetsh($"advfirewall firewall add rule name=\"{"Ovpnix-KS-"}OpenVPNApp\" dir=out action=allow program=\"{text}\"");
			}
			string text2 = Path.Combine(baseDirectory, "bin", "wireguard.exe");
			if (!File.Exists(text2))
			{
				text2 = Path.Combine(baseDirectory, "wireguard.exe");
			}
			if (File.Exists(text2))
			{
				RunNetsh($"advfirewall firewall add rule name=\"{"Ovpnix-KS-"}WireGuardApp\" dir=out action=allow program=\"{text2}\"");
			}
			if (!string.IsNullOrWhiteSpace(vpnServerIp))
			{
				RunNetsh("advfirewall firewall add rule name=\"Ovpnix-KS-ServerIP\" dir=out action=allow remoteip=" + vpnServerIp);
			}
			RunNetsh("advfirewall firewall add rule name=\"Ovpnix-KS-BlockLeaks\" dir=out action=block");
			_isActive = true;
		}
		catch (Exception)
		{
		}
	}

	public static void SetIpv6Shield(bool enabled)
	{
		try
		{
			RunNetsh("advfirewall firewall delete rule name=\"Ovpnix-KS-IPv6\"");
			_ipv6Shield = false;
			if (enabled)
			{
				RunNetsh("advfirewall firewall add rule name=\"Ovpnix-KS-IPv6\" dir=out action=block remoteip=2000::/3 profile=any");
				_ipv6Shield = true;
			}
		}
		catch (Exception)
		{
		}
	}

	public static void Disable()
	{
		try
		{
			RunNetsh("advfirewall firewall delete rule name=\"Ovpnix-KS-Loopback\"");
			RunNetsh("advfirewall firewall delete rule name=\"Ovpnix-KS-LAN\"");
			RunNetsh("advfirewall firewall delete rule name=\"Ovpnix-KS-DHCP\"");
			RunNetsh("advfirewall firewall delete rule name=\"Ovpnix-KS-OpenVPNApp\"");
			RunNetsh("advfirewall firewall delete rule name=\"Ovpnix-KS-WireGuardApp\"");
			RunNetsh("advfirewall firewall delete rule name=\"Ovpnix-KS-ServerIP\"");
			RunNetsh("advfirewall firewall delete rule name=\"Ovpnix-KS-BlockLeaks\"");
			RunNetsh("advfirewall firewall delete rule name=\"Ovpnix-KS-BlockAll\"");
			RunNetsh("advfirewall firewall delete rule name=\"Ovpnix-KS-IPv6\"");
			_ipv6Shield = false;
			_isActive = false;
		}
		catch (Exception)
		{
		}
	}

	private static void RunNetsh(string args)
	{
		try
		{
			Process.Start(new ProcessStartInfo("netsh.exe", args)
			{
				CreateNoWindow = true,
				UseShellExecute = false,
				WindowStyle = ProcessWindowStyle.Hidden
			})?.WaitForExit(1000);
		}
		catch
		{
		}
	}
}
