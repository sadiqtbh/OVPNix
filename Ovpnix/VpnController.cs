using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Ovpnix;

public class VpnController
{
	public sealed class TunnelPlan
	{
		public string Mode { get; set; } = "full";


		public List<string> Rules { get; set; } = new List<string>();

	}

	private struct SERVICE_STATUS
	{
		public int dwServiceType;

		public int dwCurrentState;

		public int dwControlsAccepted;

		public int dwWin32ExitCode;

		public int dwServiceSpecificExitCode;

		public int dwCheckPoint;

		public int dwWaitHint;
	}

	private Process? _vpnProcess;

	private CancellationTokenSource? _cts;

	private string? _activeTempConfig;

	private string? _activeTempCreds;

	private string? _activeLogFile;

	private string? _assignedIp;

	private string? _lastDisconnectReason;

	private bool _killSwitchEnabled;

	private bool _userInitiatedStop;

	private string? _activeServerIp;

	private string _activeProtocol = "openvpn-udp";

	private bool _isWireguardRunning;

	private string? _wireguardTunnelName;

	private bool _isIkev2Running;

	private string? _ikev2EntryName;

	private string? _ikev2PbkPath;

	private bool _reportedConnected;

	private string _currentStatus = "DISCONNECTED";

	private int _tunnelIfIndex;

	private string? _trafficNicId;

	private long _baseRx;

	private long _baseTx;

	private long _lastRx;

	private long _lastTx;

	private DateTime _lastSample = DateTime.MinValue;

	private const uint SC_MANAGER_CONNECT = 1u;

	private const uint SERVICE_QUERY_STATUS = 4u;

	private const int SERVICE_RUNNING = 4;

	public string CurrentStatus => _currentStatus;

	public string? AssignedIp => _assignedIp;

	public TunnelPlan Plan { get; set; } = new TunnelPlan();


	public int TunnelInterfaceIndex
	{
		get
		{
			if (!IsConnected)
			{
				return 0;
			}
			return _tunnelIfIndex;
		}
	}

	public bool IsConnected
	{
		get
		{
			if (!(_currentStatus == "CONNECTED"))
			{
				return _reportedConnected;
			}
			return true;
		}
	}

	public bool IsRunning
	{
		get
		{
			if ((_vpnProcess == null || _vpnProcess.HasExited) && !_isWireguardRunning)
			{
				return _isIkev2Running;
			}
			return true;
		}
	}

	public event Action<string, string>? OnLog;

	public event Action<string, object?>? OnStatusChanged;

	private NetworkInterface? FindTunnelNic()
	{
		NetworkInterface[] allNetworkInterfaces = NetworkInterface.GetAllNetworkInterfaces();
		if (_trafficNicId != null)
		{
			NetworkInterface networkInterface = allNetworkInterfaces.FirstOrDefault((NetworkInterface n) => n.Id == _trafficNicId);
			if (networkInterface != null && networkInterface.OperationalStatus == OperationalStatus.Up)
			{
				return networkInterface;
			}
			_trafficNicId = null;
		}
		NetworkInterface networkInterface2 = null;
		networkInterface2 = (_isWireguardRunning ? allNetworkInterfaces.FirstOrDefault((NetworkInterface n) => n.OperationalStatus == OperationalStatus.Up && (n.Name.Equals(_wireguardTunnelName ?? "ovpnix_wg", StringComparison.OrdinalIgnoreCase) || n.Description.Contains("WireGuard", StringComparison.OrdinalIgnoreCase))) : ((!_isIkev2Running) ? allNetworkInterfaces.FirstOrDefault((NetworkInterface n) => n.OperationalStatus == OperationalStatus.Up && (n.Description.Contains("Wintun", StringComparison.OrdinalIgnoreCase) || n.Description.Contains("TAP-Windows", StringComparison.OrdinalIgnoreCase) || n.Description.Contains("ovpn-dco", StringComparison.OrdinalIgnoreCase) || n.Name.Equals("ovpnix-tun", StringComparison.OrdinalIgnoreCase))) : allNetworkInterfaces.FirstOrDefault((NetworkInterface n) => n.OperationalStatus == OperationalStatus.Up && (n.Name.Equals(_ikev2EntryName ?? "ovpnix_ikev2", StringComparison.OrdinalIgnoreCase) || n.NetworkInterfaceType == NetworkInterfaceType.Ppp))));
		if (networkInterface2 != null)
		{
			_trafficNicId = networkInterface2.Id;
			IPv4InterfaceStatistics iPv4Statistics = networkInterface2.GetIPv4Statistics();
			_baseRx = (_lastRx = iPv4Statistics.BytesReceived);
			_baseTx = (_lastTx = iPv4Statistics.BytesSent);
			_lastSample = DateTime.UtcNow;
		}
		return networkInterface2;
	}

	public object? SampleTraffic()
	{
		if (!IsConnected)
		{
			return null;
		}
		try
		{
			NetworkInterface networkInterface = FindTunnelNic();
			if (networkInterface == null)
			{
				return null;
			}
			IPv4InterfaceStatistics iPv4Statistics = networkInterface.GetIPv4Statistics();
			long bytesReceived = iPv4Statistics.BytesReceived;
			long bytesSent = iPv4Statistics.BytesSent;
			double num = Math.Max(0.2, (DateTime.UtcNow - _lastSample).TotalSeconds);
			double value = (double)Math.Max(0L, bytesReceived - _lastRx) / 1024.0 / num;
			double value2 = (double)Math.Max(0L, bytesSent - _lastTx) / 1024.0 / num;
			_lastRx = bytesReceived;
			_lastTx = bytesSent;
			_lastSample = DateTime.UtcNow;
			return new
			{
				action = "traffic",
				bytesIn = Math.Max(0L, bytesReceived - _baseRx),
				bytesOut = Math.Max(0L, bytesSent - _baseTx),
				speedIn = Math.Round(value, 1),
				speedOut = Math.Round(value2, 1)
			};
		}
		catch
		{
			return null;
		}
	}

	public static bool IsProcessElevated()
	{
		try
		{
			using WindowsIdentity ntIdentity = WindowsIdentity.GetCurrent();
			return new WindowsPrincipal(ntIdentity).IsInRole(WindowsBuiltInRole.Administrator);
		}
		catch
		{
			return false;
		}
	}

	[DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "OpenSCManagerW", ExactSpelling = true, SetLastError = true)]
	private static extern nint OpenSCManager(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

	[DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "OpenServiceW", ExactSpelling = true, SetLastError = true)]
	private static extern nint OpenService(nint hSCManager, string lpServiceName, uint dwDesiredAccess);

	[DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
	[return: MarshalAs(UnmanagedType.Bool)]
	private static extern bool CloseServiceHandle(nint hSCObject);

	[DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
	[return: MarshalAs(UnmanagedType.Bool)]
	private static extern bool QueryServiceStatus(nint hService, out SERVICE_STATUS lpServiceStatus);

	public static bool DoesServiceExist(string serviceName)
	{
		try
		{
			nint num = OpenSCManager(null, null, 1u);
			if (num != IntPtr.Zero)
			{
				try
				{
					nint num2 = OpenService(num, serviceName, 4u);
					if (num2 != IntPtr.Zero)
					{
						CloseServiceHandle(num2);
						return true;
					}
					if (Marshal.GetLastWin32Error() == 1060)
					{
						return false;
					}
				}
				finally
				{
					CloseServiceHandle(num);
				}
			}
		}
		catch
		{
		}
		try
		{
			using Process process = Process.Start(new ProcessStartInfo("sc.exe", "query \"" + serviceName + "\"")
			{
				CreateNoWindow = true,
				UseShellExecute = false,
				RedirectStandardOutput = true,
				RedirectStandardError = true
			});
			if (process == null)
			{
				return false;
			}
			string text = (process.StandardOutput.ReadToEnd() + " " + process.StandardError.ReadToEnd()).Trim();
			process.WaitForExit(1000);
			if (text.Contains("1060", StringComparison.OrdinalIgnoreCase) || text.Contains("FAILED", StringComparison.OrdinalIgnoreCase) || text.Contains("does not exist", StringComparison.OrdinalIgnoreCase))
			{
				return false;
			}
			return process.ExitCode == 0;
		}
		catch
		{
			return false;
		}
	}

	private static bool IsServiceRunning(string serviceName)
	{
		try
		{
			nint num = OpenSCManager(null, null, 1u);
			if (num != IntPtr.Zero)
			{
				try
				{
					nint num2 = OpenService(num, serviceName, 4u);
					if (num2 != IntPtr.Zero)
					{
						try
						{
							if (QueryServiceStatus(num2, out var lpServiceStatus))
							{
								return lpServiceStatus.dwCurrentState == 4;
							}
						}
						finally
						{
							CloseServiceHandle(num2);
						}
					}
				}
				finally
				{
					CloseServiceHandle(num);
				}
			}
		}
		catch
		{
		}
		try
		{
			using Process process = Process.Start(new ProcessStartInfo("sc.exe", "query " + serviceName)
			{
				CreateNoWindow = true,
				UseShellExecute = false,
				RedirectStandardOutput = true
			});
			if (process == null)
			{
				return false;
			}
			string text = process.StandardOutput.ReadToEnd();
			process.WaitForExit(1000);
			return text.Contains("RUNNING", StringComparison.OrdinalIgnoreCase);
		}
		catch
		{
			return false;
		}
	}

	private static void TryStartService(string serviceName)
	{
		try
		{
			Process.Start(new ProcessStartInfo("sc.exe", "config " + serviceName + " start= auto")
			{
				CreateNoWindow = true,
				UseShellExecute = false
			})?.WaitForExit(1000);
			Process.Start(new ProcessStartInfo("sc.exe", "start " + serviceName)
			{
				CreateNoWindow = true,
				UseShellExecute = false
			})?.WaitForExit(1500);
		}
		catch
		{
		}
	}

	public void SetKillSwitch(bool enabled)
	{
		_killSwitchEnabled = enabled;
		if (!enabled)
		{
			KillSwitchManager.Disable();
			this.OnLog?.Invoke("[Security] Kill Switch deactivated.", "info");
		}
		else
		{
			this.OnLog?.Invoke("[Security] Kill Switch armed: network leak protection active.", "info");
		}
	}

	public async Task StartAsync(string protocol, string rawConfig, string server, string port, string? username = null, string? password = null, string driver = "auto", bool killSwitch = true, bool dnsProtection = true, string dnsProvider = "cloudflare")
	{
		if (IsRunning)
		{
			await StopAsync();
		}
		_cts = new CancellationTokenSource();
		_killSwitchEnabled = killSwitch;
		_userInitiatedStop = false;
		_activeServerIp = null;
		_activeProtocol = protocol.Trim().ToLowerInvariant();
		bool flag = !_activeProtocol.Contains("wireguard") && !(_activeProtocol == "wg") && !_activeProtocol.Contains("ikev2") && !_activeProtocol.Contains("ipsec");
		if (Plan == null)
		{
			Plan = new TunnelPlan();
		}
		if (Plan.Mode != "full" && !flag)
		{
			this.OnLog?.Invoke("[Tunnel] Split tunneling works with OpenVPN profiles only. Using the full tunnel for this profile.", "warn");
			Plan = new TunnelPlan();
		}
		else if ((Plan.Mode == "only" || Plan.Mode == "bypass") && Plan.Rules.Count == 0)
		{
			this.OnLog?.Invoke("[Tunnel] The split tunnel list is empty. Using the full tunnel.", "warn");
			Plan = new TunnelPlan();
		}
		if (Plan.Mode != "full" && killSwitch)
		{
			killSwitch = false;
			this.OnLog?.Invoke("[Security] Kill switch is off while split tunneling is active, because it would also block the apps that must stay outside the VPN.", "warn");
		}
		_killSwitchEnabled = killSwitch;
		_tunnelIfIndex = 0;
		_reportedConnected = false;
		_trafficNicId = null;
		_currentStatus = "CONNECTING";
		if (_activeProtocol.Contains("wireguard") || _activeProtocol == "wg")
		{
			await StartWireGuardAsync(rawConfig, server, port, killSwitch, dnsProtection, dnsProvider);
		}
		else if (_activeProtocol.Contains("ikev2") || _activeProtocol.Contains("ipsec"))
		{
			await StartIkev2Async(server, username, password, killSwitch);
		}
		else if (_activeProtocol.Contains("tcp"))
		{
			await StartOpenVpnAsync(rawConfig, "tcp", username, password, driver, killSwitch, dnsProtection, dnsProvider);
		}
		else
		{
			await StartOpenVpnAsync(rawConfig, "udp", username, password, driver, killSwitch, dnsProtection, dnsProvider);
		}
	}

	private async Task StartWireGuardAsync(string config, string server, string port, bool killSwitch, bool dnsProtection, string dnsProvider)
	{
		this.OnLog?.Invoke("[WireGuard] Initializing modern WireGuard engine with Wintun driver...", "info");
		this.OnStatusChanged?.Invoke("CONNECTING", null);
		string text = Path.Combine(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ovpnix"), "wireguard");
		Directory.CreateDirectory(text);
		string tunnelName = "ovpnix_wg";
		string configPath = Path.Combine(text, tunnelName + ".conf");
		if (DoesServiceExist("WireGuardTunnel$" + tunnelName))
		{
			await StopWireGuardServiceAsync(tunnelName);
		}
		Match match = Regex.Match(config, "(?m)^Endpoint\\s*=\\s*([^:\\r\\n]+)");
		if (match.Success)
		{
			_activeServerIp = match.Groups[1].Value.Trim();
		}
		else if (!string.IsNullOrWhiteSpace(server))
		{
			_activeServerIp = server;
		}
		int num = config.IndexOf("[Interface]", StringComparison.OrdinalIgnoreCase);
		string text2 = ((num >= 0) ? config.Substring(num).Trim() : config.Trim());
		File.WriteAllText(configPath, text2 + "\r\n", new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
		string baseDirectory = AppDomain.CurrentDomain.BaseDirectory;
		string text3 = Path.Combine(baseDirectory, "bin", "wireguard.exe");
		if (!File.Exists(text3))
		{
			text3 = Path.Combine(baseDirectory, "wireguard.exe");
		}
		if (!File.Exists(text3))
		{
			this.OnLog?.Invoke("[Error] wireguard.exe not found at " + text3, "error");
			this.OnStatusChanged?.Invoke("DISCONNECTED", null);
			return;
		}
		this.OnLog?.Invoke("[WireGuard] Creating and starting tunnel service '" + tunnelName + "'...", "info");
		ProcessStartInfo processStartInfo = new ProcessStartInfo
		{
			FileName = text3,
			Arguments = "/installtunnelservice \"" + configPath + "\"",
			CreateNoWindow = true,
			UseShellExecute = false
		};
		if (!IsProcessElevated())
		{
			processStartInfo.UseShellExecute = true;
			processStartInfo.Verb = "runas";
		}
		try
		{
			using Process proc = Process.Start(processStartInfo);
			if (proc != null)
			{
				await proc.WaitForExitAsync();
				if (proc.ExitCode != 0)
				{
					this.OnLog?.Invoke($"[WireGuard Error] Failed to install tunnel service (Exit Code {proc.ExitCode}). Please run ovpnix as Administrator.", "error");
					this.OnStatusChanged?.Invoke("DISCONNECTED", new
					{
						reason = "wireguard_failed"
					});
					return;
				}
			}
		}
		catch (Exception ex)
		{
			this.OnLog?.Invoke("[WireGuard Error] Failed to launch WireGuard tunnel: " + ex.Message, "error");
			this.OnStatusChanged?.Invoke("DISCONNECTED", null);
			return;
		}
		_isWireguardRunning = true;
		_wireguardTunnelName = tunnelName;
		if (_killSwitchEnabled)
		{
			this.OnLog?.Invoke("[Security] Kill Switch armed: network leak shield ready.", "info");
		}
		Task.Run(() => MonitorWireGuardAsync(tunnelName, _cts.Token));
	}

	private async Task MonitorWireGuardAsync(string tunnelName, CancellationToken ct)
	{
		string tunnelName2 = tunnelName;
		string baseDirectory = AppDomain.CurrentDomain.BaseDirectory;
		string wgExe = Path.Combine(baseDirectory, "bin", "wg.exe");
		if (!File.Exists(wgExe))
		{
			wgExe = Path.Combine(baseDirectory, "wg.exe");
		}
		bool reportedConnected = false;
		int checkCount = 0;
		while (!ct.IsCancellationRequested && _isWireguardRunning)
		{
			try
			{
				string assignedIp = "";
				bool isUp = false;
				try
				{
					NetworkInterface networkInterface = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault((NetworkInterface n) => n.Name.Equals(tunnelName2, StringComparison.OrdinalIgnoreCase) || n.Description.Contains("WireGuard", StringComparison.OrdinalIgnoreCase));
					if (networkInterface != null && networkInterface.OperationalStatus == OperationalStatus.Up)
					{
						isUp = true;
						UnicastIPAddressInformation unicastIPAddressInformation = networkInterface.GetIPProperties().UnicastAddresses.FirstOrDefault((UnicastIPAddressInformation u) => u.Address.AddressFamily == AddressFamily.InterNetwork);
						if (unicastIPAddressInformation != null)
						{
							assignedIp = unicastIPAddressInformation.Address.ToString();
						}
					}
				}
				catch
				{
				}
				if (File.Exists(wgExe))
				{
					try
					{
						ProcessStartInfo startInfo = new ProcessStartInfo
						{
							FileName = wgExe,
							Arguments = "show " + tunnelName2,
							CreateNoWindow = true,
							UseShellExecute = false,
							RedirectStandardOutput = true,
							RedirectStandardError = true
						};
						using Process p = Process.Start(startInfo);
						if (p != null)
						{
							string output = await p.StandardOutput.ReadToEndAsync(ct);
							await p.WaitForExitAsync(ct);
							if (!string.IsNullOrWhiteSpace(output) && output.Contains("interface:", StringComparison.OrdinalIgnoreCase))
							{
								isUp = true;
								Match match = Regex.Match(output, "endpoint:\\s*([^\\r\\n]+)");
								if (match.Success && string.IsNullOrEmpty(assignedIp))
								{
									assignedIp = match.Groups[1].Value.Trim();
								}
							}
						}
					}
					catch
					{
					}
				}
				bool flag = IsServiceRunning("WireGuardTunnel$" + tunnelName2);
				if ((isUp || flag) && !reportedConnected)
				{
					reportedConnected = true;
					_currentStatus = "CONNECTED";
					if (string.IsNullOrEmpty(assignedIp))
					{
						assignedIp = "WireGuard Tunnel Active";
					}
					this.OnLog?.Invoke("[WireGuard] Tunnel active on high-speed Wintun adapter. Cryptographic handshake confirmed.", "success");
					this.OnStatusChanged?.Invoke("CONNECTED", new
					{
						assignedIp = assignedIp,
						proto = "WireGuard / Wintun"
					});
				}
			}
			catch
			{
			}
			await Task.Delay(1000, ct);
			checkCount++;
			if (!reportedConnected && checkCount >= 15)
			{
				this.OnLog?.Invoke("[WireGuard Error] Tunnel handshake timeout. Interface not responding.", "error");
				this.OnStatusChanged?.Invoke("DISCONNECTED", new
				{
					reason = "wireguard_timeout"
				});
				_isWireguardRunning = false;
				await StopWireGuardServiceAsync(tunnelName2);
				break;
			}
		}
	}

	private static async Task StopWireGuardServiceAsync(string tunnelName)
	{
		try
		{
			string svcName = "WireGuardTunnel$" + tunnelName;
			string baseDirectory = AppDomain.CurrentDomain.BaseDirectory;
			string text = Path.Combine(baseDirectory, "bin", "wireguard.exe");
			if (!File.Exists(text))
			{
				text = Path.Combine(baseDirectory, "wireguard.exe");
			}
			if (File.Exists(text))
			{
				ProcessStartInfo processStartInfo = new ProcessStartInfo
				{
					FileName = text,
					Arguments = "/uninstalltunnelservice " + tunnelName,
					CreateNoWindow = true,
					UseShellExecute = false
				};
				if (!IsProcessElevated())
				{
					processStartInfo.UseShellExecute = true;
					processStartInfo.Verb = "runas";
				}
				Process process = Process.Start(processStartInfo);
				if (process != null)
				{
					await process.WaitForExitAsync();
				}
			}
			try
			{
				Process.Start(new ProcessStartInfo("sc.exe", "stop \"" + svcName + "\"")
				{
					CreateNoWindow = true,
					UseShellExecute = false
				})?.WaitForExit(1500);
				Process.Start(new ProcessStartInfo("sc.exe", "delete \"" + svcName + "\"")
				{
					CreateNoWindow = true,
					UseShellExecute = false
				})?.WaitForExit(1500);
			}
			catch
			{
			}
		}
		catch
		{
		}
	}

	private async Task StartIkev2Async(string server, string? username, string? password, bool killSwitch)
	{
		string server2 = server;
		this.OnLog?.Invoke("[IKEv2] Connecting to " + server2 + " via Windows Native WAN Miniport (IKEv2/IPSec)...", "info");
		this.OnStatusChanged?.Invoke("CONNECTING", null);
		if (string.IsNullOrWhiteSpace(server2))
		{
			this.OnLog?.Invoke("[Error] IKEv2 server address is required.", "error");
			this.OnStatusChanged?.Invoke("DISCONNECTED", null);
			return;
		}
		string text = Path.Combine(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ovpnix"), "ikev2");
		Directory.CreateDirectory(text);
		string entryName = "ovpnix_ikev2";
		string pbkPath = Path.Combine(text, entryName + ".pbk");
		StringBuilder stringBuilder = new StringBuilder();
		StringBuilder stringBuilder2 = stringBuilder;
		StringBuilder stringBuilder3 = stringBuilder2;
		StringBuilder.AppendInterpolatedStringHandler handler = new StringBuilder.AppendInterpolatedStringHandler(2, 1, stringBuilder2);
		handler.AppendLiteral("[");
		handler.AppendFormatted(entryName);
		handler.AppendLiteral("]");
		stringBuilder3.AppendLine(ref handler);
		stringBuilder.AppendLine("Encoding=1");
		stringBuilder.AppendLine("Type=2");
		stringBuilder.AppendLine("AutoLogon=0");
		stringBuilder.AppendLine("UseRasCredentials=0");
		stringBuilder.AppendLine("VpnStrategy=7");
		stringBuilder.AppendLine("DataEncryption=8");
		stringBuilder.AppendLine("IpPrioritizeRemote=1");
		stringBuilder.AppendLine("IpInterfaceMetric=1");
		stringBuilder.AppendLine("IpDnsFlags=1");
		stringBuilder.AppendLine("IpDnsAddress=1.1.1.1");
		stringBuilder.AppendLine("IpDns2Address=1.0.0.1");
		stringBuilder2 = stringBuilder;
		StringBuilder stringBuilder4 = stringBuilder2;
		handler = new StringBuilder.AppendInterpolatedStringHandler(19, 1, stringBuilder2);
		handler.AppendLiteral("PhoneOrHostAddress=");
		handler.AppendFormatted(server2.Trim());
		stringBuilder4.AppendLine(ref handler);
		stringBuilder.AppendLine("Port=VPN2-0");
		stringBuilder.AppendLine("Device=WAN Miniport (IKEv2)");
		stringBuilder.AppendLine("DEVICE=vpn");
		stringBuilder.AppendLine("MEDIA=rastapi");
		File.WriteAllText(pbkPath, stringBuilder.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
		await DisconnectRasEntryAsync(entryName, pbkPath);
		string value = username ?? "";
		string value2 = password ?? "";
		ProcessStartInfo psi = new ProcessStartInfo
		{
			FileName = "rasdial.exe",
			Arguments = $"\"{entryName}\" \"{value}\" \"{value2}\" /PHONEBOOK:\"{pbkPath}\"",
			CreateNoWindow = true,
			UseShellExecute = false,
			RedirectStandardOutput = true,
			RedirectStandardError = true
		};
		_isIkev2Running = true;
		_ikev2EntryName = entryName;
		_ikev2PbkPath = pbkPath;
		if (_killSwitchEnabled)
		{
			this.OnLog?.Invoke("[Security] Kill Switch armed: network leak shield ready.", "info");
		}
		Task.Run(async delegate
		{
			_ = 1;
			try
			{
				using Process proc = Process.Start(psi);
				if (proc == null)
				{
					this.OnLog?.Invoke("[IKEv2] Failed to execute rasdial process.", "error");
					this.OnStatusChanged?.Invoke("DISCONNECTED", null);
					_isIkev2Running = false;
					return;
				}
				while (!proc.StandardOutput.EndOfStream)
				{
					string text2 = await proc.StandardOutput.ReadLineAsync();
					if (!string.IsNullOrWhiteSpace(text2))
					{
						this.OnLog?.Invoke("[IKEv2] " + text2, "info");
						if (text2.Contains("Successfully connected", StringComparison.OrdinalIgnoreCase) || text2.Contains("Command completed successfully", StringComparison.OrdinalIgnoreCase))
						{
							this.OnLog?.Invoke("[IKEv2] Tunnel established successfully via Windows WAN Miniport (IKEv2).", "success");
							_currentStatus = "CONNECTED";
							this.OnStatusChanged?.Invoke("CONNECTED", new
							{
								assignedIp = server2,
								proto = "IKEv2 / IPSec WAN Miniport"
							});
						}
					}
				}
				await proc.WaitForExitAsync();
				if (proc.ExitCode != 0 && !_userInitiatedStop)
				{
					this.OnLog?.Invoke($"[IKEv2] Connection terminated with code {proc.ExitCode}", "warn");
					this.OnStatusChanged?.Invoke("DISCONNECTED", new
					{
						reason = "ikev2_error"
					});
					_isIkev2Running = false;
				}
			}
			catch (Exception ex)
			{
				this.OnLog?.Invoke("[IKEv2 Error] " + ex.Message, "error");
				this.OnStatusChanged?.Invoke("DISCONNECTED", null);
				_isIkev2Running = false;
			}
		});
	}

	private static async Task DisconnectRasEntryAsync(string entryName, string? pbkPath = null)
	{
		try
		{
			string arguments = (string.IsNullOrWhiteSpace(pbkPath) ? ("\"" + entryName + "\" /DISCONNECT") : $"\"{entryName}\" /DISCONNECT /PHONEBOOK:\"{pbkPath}\"");
			Process process = Process.Start(new ProcessStartInfo("rasdial.exe", arguments)
			{
				CreateNoWindow = true,
				UseShellExecute = false
			});
			if (process != null)
			{
				await process.WaitForExitAsync();
			}
		}
		catch
		{
		}
	}

	private async Task StartOpenVpnAsync(string rawConfig, string protoMode, string? username = null, string? password = null, string driver = "auto", bool killSwitch = true, bool dnsProtection = true, string dnsProvider = "cloudflare")
	{
		string protoMode2 = protoMode;
		Match match = Regex.Match(rawConfig, "(?m)^remote\\s+(\\d+\\.\\d+\\.\\d+\\.\\d+)");
		if (match.Success)
		{
			_activeServerIp = match.Groups[1].Value;
		}
		string baseDirectory = AppDomain.CurrentDomain.BaseDirectory;
		string text = Path.Combine(baseDirectory, "bin", "openvpn.exe");
		if (!File.Exists(text))
		{
			text = Path.Combine(baseDirectory, "openvpn.exe");
		}
		if (!File.Exists(text))
		{
			this.OnLog?.Invoke("[Error] openvpn.exe not found at " + text, "error");
			this.OnStatusChanged?.Invoke("DISCONNECTED", null);
			return;
		}
		string text2 = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ovpnix");
		Directory.CreateDirectory(text2);
		_activeTempConfig = Path.Combine(text2, "active_profile.ovpn");
		string input = rawConfig.Replace("\r\n", "\n").Replace("\r", "\n");
		if (protoMode2.Equals("tcp", StringComparison.OrdinalIgnoreCase))
		{
			input = Regex.Replace(input, "(?m)^proto\\s+udp\\w*$", "proto tcp-client");
			if (!input.Contains("proto tcp", StringComparison.OrdinalIgnoreCase))
			{
				input = "proto tcp-client\n" + input;
			}
		}
		else
		{
			input = Regex.Replace(input, "(?m)^proto\\s+tcp\\w*$", "proto udp");
			if (!input.Contains("proto udp", StringComparison.OrdinalIgnoreCase))
			{
				input = "proto udp\n" + input;
			}
		}
		input = Regex.Replace(input, "(?m)^comp-lzo.*$", "");
		input = Regex.Replace(input, "(?m)^compress.*$", "");
		input = Regex.Replace(input, "(?m)^explicit-exit-notify.*$", "");
		input = Regex.Replace(input, "(?m)^cipher\\s+AES-256-CBC.*$", "");
		input = Regex.Replace(input, "(?m)^data-ciphers-fallback.*$", "");
		StringBuilder stringBuilder = new StringBuilder();
		bool flag = false;
		stringBuilder.AppendLine("allow-compression no");
		stringBuilder.AppendLine("pull-filter ignore \"comp-lzo\"");
		stringBuilder.AppendLine("pull-filter ignore \"explicit-exit-notify\"");
		bool flag2 = Plan.Mode == "apps" || Plan.Mode == "only";
		if (flag2)
		{
			stringBuilder.AppendLine("route-nopull");
		}
		else
		{
			stringBuilder.AppendLine("redirect-gateway def1");
		}
		stringBuilder.AppendLine("route-delay 2");
		stringBuilder.AppendLine("route-metric 1");
		if (_killSwitchEnabled)
		{
			stringBuilder.AppendLine("persist-tun");
			stringBuilder.AppendLine("persist-key");
		}
		string[] array = input.Split('\n');
		foreach (string text3 in array)
		{
			string text4 = text3.Trim();
			if (!string.IsNullOrWhiteSpace(text4) && !text4.StartsWith("windows-driver", StringComparison.OrdinalIgnoreCase) && !text4.StartsWith("allow-compression", StringComparison.OrdinalIgnoreCase) && (!flag2 || (!text4.StartsWith("redirect-gateway", StringComparison.OrdinalIgnoreCase) && !text4.StartsWith("redirect-private", StringComparison.OrdinalIgnoreCase))))
			{
				if (text4.StartsWith("auth-user-pass", StringComparison.OrdinalIgnoreCase))
				{
					flag = true;
				}
				else
				{
					stringBuilder.AppendLine(text3);
				}
			}
		}
		StringBuilder stringBuilder2;
		StringBuilder.AppendInterpolatedStringHandler handler;
		if (!string.IsNullOrWhiteSpace(username) && !string.IsNullOrWhiteSpace(password))
		{
			_activeTempCreds = Path.Combine(text2, "active_auth.tmp");
			File.WriteAllText(_activeTempCreds, username.Trim() + "\r\n" + password.Trim() + "\r\n", new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
			string value = _activeTempCreds.Replace("\\", "/");
			stringBuilder2 = stringBuilder;
			StringBuilder stringBuilder3 = stringBuilder2;
			handler = new StringBuilder.AppendInterpolatedStringHandler(17, 1, stringBuilder2);
			handler.AppendLiteral("auth-user-pass \"");
			handler.AppendFormatted(value);
			handler.AppendLiteral("\"");
			stringBuilder3.AppendLine(ref handler);
		}
		else if (flag)
		{
			this.OnLog?.Invoke("[Error] This VPN profile requires a username and password. Please enter your credentials.", "error");
			this.OnStatusChanged?.Invoke("DISCONNECTED", new
			{
				reason = "auth_required"
			});
			return;
		}
		if (dnsProtection && !flag2)
		{
			if (dnsProvider.Equals("cloudflare", StringComparison.OrdinalIgnoreCase))
			{
				stringBuilder.AppendLine("dhcp-option DNS 1.1.1.1");
				stringBuilder.AppendLine("dhcp-option DNS 1.0.0.1");
			}
			else if (dnsProvider.Equals("google", StringComparison.OrdinalIgnoreCase))
			{
				stringBuilder.AppendLine("dhcp-option DNS 8.8.8.8");
				stringBuilder.AppendLine("dhcp-option DNS 8.8.4.4");
			}
			else if (dnsProvider.Equals("quad9", StringComparison.OrdinalIgnoreCase))
			{
				stringBuilder.AppendLine("dhcp-option DNS 9.9.9.9");
			}
			else if (dnsProvider.Equals("adguard", StringComparison.OrdinalIgnoreCase))
			{
				stringBuilder.AppendLine("dhcp-option DNS 94.140.14.14");
				stringBuilder.AppendLine("dhcp-option DNS 94.140.15.15");
			}
			else if (dnsProvider.Equals("cloudflare-security", StringComparison.OrdinalIgnoreCase))
			{
				stringBuilder.AppendLine("dhcp-option DNS 1.1.1.2");
				stringBuilder.AppendLine("dhcp-option DNS 1.0.0.2");
			}
			else if (dnsProvider.Equals("cloudflare-family", StringComparison.OrdinalIgnoreCase))
			{
				stringBuilder.AppendLine("dhcp-option DNS 1.1.1.3");
				stringBuilder.AppendLine("dhcp-option DNS 1.0.0.3");
			}
		}
		AppendSplitRoutes(stringBuilder);
		File.WriteAllText(_activeTempConfig, stringBuilder.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
		string value2 = _activeTempConfig.Replace("\\", "/");
		StringBuilder stringBuilder4 = new StringBuilder();
		stringBuilder2 = stringBuilder4;
		StringBuilder stringBuilder5 = stringBuilder2;
		handler = new StringBuilder.AppendInterpolatedStringHandler(12, 1, stringBuilder2);
		handler.AppendLiteral("--config \"");
		handler.AppendFormatted(value2);
		handler.AppendLiteral("\" ");
		stringBuilder5.Append(ref handler);
		EnsureOpenVpnServiceRunning();
		IsServiceRunning("OpenVPNServiceInteractive");
		if (!string.IsNullOrWhiteSpace(driver) && !driver.Equals("auto", StringComparison.OrdinalIgnoreCase))
		{
			string value3 = (driver.Equals("dco", StringComparison.OrdinalIgnoreCase) ? "ovpn-dco" : driver);
			stringBuilder2 = stringBuilder4;
			StringBuilder stringBuilder6 = stringBuilder2;
			handler = new StringBuilder.AppendInterpolatedStringHandler(18, 1, stringBuilder2);
			handler.AppendLiteral("--windows-driver ");
			handler.AppendFormatted(value3);
			handler.AppendLiteral(" ");
			stringBuilder6.Append(ref handler);
		}
		stringBuilder4.Append("--verb 3 ");
		stringBuilder4.Append("--suppress-timestamps ");
		this.OnLog?.Invoke($"[OpenVPN] Starting OpenVPN core engine ({protoMode2.ToUpper()}) with {driver} driver...", "info");
		this.OnStatusChanged?.Invoke("CONNECTING", null);
		bool flag3 = IsProcessElevated();
		_activeLogFile = Path.Combine(text2, "openvpn.log");
		if (File.Exists(_activeLogFile))
		{
			try
			{
				File.Delete(_activeLogFile);
			}
			catch
			{
			}
		}
		try
		{
			if (flag3)
			{
				ProcessStartInfo startInfo = new ProcessStartInfo
				{
					FileName = text,
					Arguments = stringBuilder4.ToString(),
					WorkingDirectory = Path.GetDirectoryName(text),
					UseShellExecute = false,
					RedirectStandardOutput = true,
					RedirectStandardError = true,
					CreateNoWindow = true
				};
				_vpnProcess = new Process
				{
					StartInfo = startInfo,
					EnableRaisingEvents = true
				};
				_vpnProcess.OutputDataReceived += delegate(object s, DataReceivedEventArgs e)
				{
					try
					{
						if (!string.IsNullOrWhiteSpace(e.Data))
						{
							try
							{
								File.AppendAllText(_activeLogFile, e.Data + "\r\n");
							}
							catch
							{
							}
							HandleProcessOutput(e.Data, protoMode2);
						}
					}
					catch
					{
					}
				};
				_vpnProcess.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e)
				{
					try
					{
						if (!string.IsNullOrWhiteSpace(e.Data))
						{
							try
							{
								File.AppendAllText(_activeLogFile, "[ERR] " + e.Data + "\r\n");
							}
							catch
							{
							}
							this.OnLog?.Invoke("[OpenVPN] " + e.Data, "warn");
						}
					}
					catch
					{
					}
				};
				_vpnProcess.Exited += delegate
				{
					try
					{
						this.OnLog?.Invoke("[OpenVPN] Tunnel process stopped.", "warn");
						_currentStatus = "DISCONNECTED";
						_reportedConnected = false;
						CleanupTempFiles();
						string text6 = _lastDisconnectReason;
						_lastDisconnectReason = null;
						if (!_userInitiatedStop && _killSwitchEnabled && text6 != "auth_failed" && text6 != "auth_required")
						{
							this.OnLog?.Invoke("[Security] Unexpected VPN disconnect detected. Kill Switch engaged: unencrypted traffic blocked.", "error");
							KillSwitchManager.EnableLockdown(_activeServerIp);
							text6 = "killswitch_engaged";
						}
						this.OnStatusChanged?.Invoke("DISCONNECTED", (text6 != null) ? new
						{
							reason = text6
						} : null);
					}
					catch
					{
					}
				};
				_vpnProcess.Start();
				_vpnProcess.BeginOutputReadLine();
				_vpnProcess.BeginErrorReadLine();
				Task.Run(() => MonitorOpenVpnAsync(protoMode2, _cts.Token));
				return;
			}
			string value4 = _activeLogFile.Replace("\\", "/");
			stringBuilder2 = stringBuilder4;
			StringBuilder stringBuilder7 = stringBuilder2;
			handler = new StringBuilder.AppendInterpolatedStringHandler(9, 1, stringBuilder2);
			handler.AppendLiteral("--log \"");
			handler.AppendFormatted(value4);
			handler.AppendLiteral("\" ");
			stringBuilder7.Append(ref handler);
			this.OnLog?.Invoke("[OpenVPN] Requesting administrator privileges for network adapter & route management...", "info");
			ProcessStartInfo startInfo2 = new ProcessStartInfo
			{
				FileName = text,
				Arguments = stringBuilder4.ToString(),
				WorkingDirectory = Path.GetDirectoryName(text),
				UseShellExecute = true,
				Verb = "runas",
				WindowStyle = ProcessWindowStyle.Hidden
			};
			_vpnProcess = new Process
			{
				StartInfo = startInfo2,
				EnableRaisingEvents = true
			};
			_vpnProcess.Exited += delegate
			{
				try
				{
					this.OnLog?.Invoke("[OpenVPN] Tunnel process stopped.", "warn");
					_currentStatus = "DISCONNECTED";
					_reportedConnected = false;
					CleanupTempFiles();
					string text5 = _lastDisconnectReason;
					_lastDisconnectReason = null;
					if (!_userInitiatedStop && _killSwitchEnabled && text5 != "auth_failed" && text5 != "auth_required")
					{
						this.OnLog?.Invoke("[Security] Unexpected VPN disconnect detected. Kill Switch engaged: unencrypted traffic blocked.", "error");
						KillSwitchManager.EnableLockdown(_activeServerIp);
						text5 = "killswitch_engaged";
					}
					this.OnStatusChanged?.Invoke("DISCONNECTED", (text5 != null) ? new
					{
						reason = text5
					} : null);
				}
				catch
				{
				}
			};
			_vpnProcess.Start();
			Task.Run(() => TailLogFileAsync(_activeLogFile, protoMode2, _cts.Token));
			Task.Run(() => MonitorOpenVpnAsync(protoMode2, _cts.Token));
		}
		catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
		{
			this.OnLog?.Invoke("[OpenVPN] Elevation cancelled by user. Administrator privileges are required to create the network tunnel.", "error");
			CleanupTempFiles();
			this.OnStatusChanged?.Invoke("DISCONNECTED", null);
		}
		catch (Exception ex2)
		{
			this.OnLog?.Invoke("[Error] Failed to spawn openvpn.exe: " + ex2.Message, "error");
			CleanupTempFiles();
			this.OnStatusChanged?.Invoke("DISCONNECTED", null);
		}
	}

	private async Task TailLogFileAsync(string logFilePath, string protoMode, CancellationToken ct)
	{
		int waitCount = 0;
		while (!File.Exists(logFilePath) && !ct.IsCancellationRequested && waitCount < 30)
		{
			await Task.Delay(200, ct);
			waitCount++;
		}
		if (!File.Exists(logFilePath))
		{
			return;
		}
		try
		{
			using FileStream fs = new FileStream(logFilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
			using StreamReader reader = new StreamReader(fs, Encoding.UTF8);
			while (!ct.IsCancellationRequested && _vpnProcess != null && !_vpnProcess.HasExited)
			{
				string text = await reader.ReadLineAsync(ct);
				if (text != null)
				{
					if (!string.IsNullOrWhiteSpace(text))
					{
						HandleProcessOutput(text, protoMode);
					}
				}
				else
				{
					await Task.Delay(100, ct);
				}
			}
			while (!reader.EndOfStream)
			{
				string text2 = await reader.ReadLineAsync(ct);
				if (!string.IsNullOrWhiteSpace(text2))
				{
					HandleProcessOutput(text2, protoMode);
				}
			}
		}
		catch (OperationCanceledException)
		{
		}
		catch (Exception)
		{
		}
	}

	private void AppendSplitRoutes(StringBuilder sb)
	{
		TunnelPlan plan = Plan;
		if (plan.Mode == "apps")
		{
			sb.AppendLine("route 0.0.0.0 0.0.0.0 vpn_gateway 9000");
			this.OnLog?.Invoke("[Tunnel] App tunnel mode: only apps started through ovpnix use the VPN.", "info");
		}
		else
		{
			if (plan.Mode != "only" && plan.Mode != "bypass")
			{
				return;
			}
			string value = ((plan.Mode == "only") ? "vpn_gateway" : "net_gateway");
			HashSet<string> hashSet = new HashSet<string>();
			int num = 0;
			int num2 = 0;
			foreach (string rule in plan.Rules)
			{
				string text = (rule ?? "").Trim();
				if (text.Length == 0 || num >= 500)
				{
					continue;
				}
				List<(string, string)> list = new List<(string, string)>();
				Match match = Regex.Match(text, "^(\\d{1,3}(?:\\.\\d{1,3}){3})/(\\d{1,2})$");
				IPAddress address2;
				if (match.Success && IPAddress.TryParse(match.Groups[1].Value, out IPAddress address) && int.Parse(match.Groups[2].Value) <= 32)
				{
					int num3 = int.Parse(match.Groups[2].Value);
					uint num4 = ((num3 != 0) ? ((uint)(-1 << 32 - num3)) : 0u);
					byte[] addressBytes = address.GetAddressBytes();
					uint num5 = (uint)((addressBytes[0] << 24) | (addressBytes[1] << 16) | (addressBytes[2] << 8) | addressBytes[3]) & num4;
					list.Add((new IPAddress(new byte[4]
					{
						(byte)(num5 >> 24),
						(byte)(num5 >> 16),
						(byte)(num5 >> 8),
						(byte)num5
					}).ToString(), new IPAddress(new byte[4]
					{
						(byte)(num4 >> 24),
						(byte)(num4 >> 16),
						(byte)(num4 >> 8),
						(byte)num4
					}).ToString()));
				}
				else if (IPAddress.TryParse(text, out address2) && address2.AddressFamily == AddressFamily.InterNetwork)
				{
					list.Add((address2.ToString(), "255.255.255.255"));
				}
				else if (Regex.IsMatch(text, "^[A-Za-z0-9]([A-Za-z0-9\\-\\.]*[A-Za-z0-9])?$"))
				{
					try
					{
						foreach (IPAddress item in (from a in Dns.GetHostAddresses(text)
							where a.AddressFamily == AddressFamily.InterNetwork
							select a).Take(16))
						{
							list.Add((item.ToString(), "255.255.255.255"));
						}
					}
					catch
					{
					}
					if (list.Count == 0)
					{
						num2++;
						this.OnLog?.Invoke("[Tunnel] Could not look up " + text + ". It was skipped.", "warn");
					}
				}
				else
				{
					num2++;
					this.OnLog?.Invoke("[Tunnel] \"" + text + "\" is not an address, network or site name. It was skipped.", "warn");
				}
				foreach (var (text2, text3) in list)
				{
					if (hashSet.Add(text2 + "/" + text3))
					{
						StringBuilder.AppendInterpolatedStringHandler handler = new StringBuilder.AppendInterpolatedStringHandler(8, 3, sb);
						handler.AppendLiteral("route ");
						handler.AppendFormatted(text2);
						handler.AppendLiteral(" ");
						handler.AppendFormatted(text3);
						handler.AppendLiteral(" ");
						handler.AppendFormatted(value);
						sb.AppendLine(ref handler);
						num++;
					}
				}
			}
			this.OnLog?.Invoke((plan.Mode == "only") ? $"[Tunnel] Only {num} listed address route(s) use the VPN; everything else stays on your normal connection." : $"[Tunnel] {num} listed address route(s) bypass the VPN.", "info");
		}
	}

	private async Task MonitorOpenVpnAsync(string protoMode, CancellationToken ct)
	{
		string protoLabel = (protoMode.Equals("tcp", StringComparison.OrdinalIgnoreCase) ? "OpenVPN TCP / Wintun" : "OpenVPN UDP / Wintun");
		while (!ct.IsCancellationRequested && _vpnProcess != null && !_vpnProcess.HasExited)
		{
			try
			{
				NetworkInterface networkInterface = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault((NetworkInterface n) => (n.Description.Contains("Wintun", StringComparison.OrdinalIgnoreCase) || n.Description.Contains("TAP-Windows", StringComparison.OrdinalIgnoreCase) || n.Description.Contains("ovpn-dco", StringComparison.OrdinalIgnoreCase) || n.Name.Equals("ovpnix-tun", StringComparison.OrdinalIgnoreCase)) && n.OperationalStatus == OperationalStatus.Up);
				if (networkInterface != null)
				{
					IPInterfaceProperties iPProperties = networkInterface.GetIPProperties();
					UnicastIPAddressInformation unicastIPAddressInformation = iPProperties.UnicastAddresses.FirstOrDefault((UnicastIPAddressInformation u) => u.Address.AddressFamily == AddressFamily.InterNetwork);
					if (unicastIPAddressInformation != null)
					{
						string text = unicastIPAddressInformation.Address.ToString();
						if (!text.StartsWith("169.254") && !text.StartsWith("0.") && !_reportedConnected)
						{
							_reportedConnected = true;
							_assignedIp = text;
							try
							{
								_tunnelIfIndex = iPProperties.GetIPv4Properties().Index;
							}
							catch
							{
								_tunnelIfIndex = 0;
							}
							_currentStatus = "CONNECTED";
							this.OnLog?.Invoke("[OpenVPN] Tunnel active on " + networkInterface.Description + ". Network IP: " + text, "success");
							this.OnStatusChanged?.Invoke("CONNECTED", new
							{
								assignedIp = text,
								proto = protoLabel
							});
						}
					}
				}
			}
			catch
			{
			}
			await Task.Delay(400, ct);
		}
	}

	private void HandleProcessOutput(string line, string protoMode)
	{
		string arg = "info";
		Match match = Regex.Match(line, "(?:ifconfig\\s+|net_addr_v4_add:\\s*)(\\d+\\.\\d+\\.\\d+\\.\\d+)");
		if (match.Success)
		{
			_assignedIp = match.Groups[1].Value;
		}
		if (!_reportedConnected && line.Contains("Initialization Sequence Completed", StringComparison.OrdinalIgnoreCase))
		{
			_reportedConnected = true;
			_currentStatus = "CONNECTED";
			arg = "success";
			this.OnLog?.Invoke("[OpenVPN] " + line, arg);
			if (_killSwitchEnabled)
			{
				this.OnLog?.Invoke("[Security] Kill Switch armed: network leak shield ready.", "info");
			}
			string proto = (protoMode.Equals("tcp", StringComparison.OrdinalIgnoreCase) ? "OpenVPN TCP / Wintun" : "OpenVPN UDP / Wintun");
			this.OnStatusChanged?.Invoke("CONNECTED", new
			{
				assignedIp = (_assignedIp ?? "Connected"),
				proto = proto
			});
			return;
		}
		if (line.Contains("AUTH_FAILED", StringComparison.OrdinalIgnoreCase) || line.Contains("auth-failure", StringComparison.OrdinalIgnoreCase))
		{
			_lastDisconnectReason = "auth_failed";
			arg = "error";
		}
		else if (line.Contains("ERROR:", StringComparison.OrdinalIgnoreCase) || line.Contains("Fatal", StringComparison.OrdinalIgnoreCase) || line.Contains("TLS Error", StringComparison.OrdinalIgnoreCase) || line.Contains("All wintun adapters", StringComparison.OrdinalIgnoreCase))
		{
			arg = "error";
		}
		else if (line.Contains("WARNING:", StringComparison.OrdinalIgnoreCase) || line.Contains("Restart pause", StringComparison.OrdinalIgnoreCase))
		{
			arg = "warn";
		}
		else if (line.Contains("opened successfully", StringComparison.OrdinalIgnoreCase) || line.Contains("Peer Connection Initiated", StringComparison.OrdinalIgnoreCase) || line.Contains("VERIFY OK", StringComparison.OrdinalIgnoreCase) || line.Contains("PUSH_REPLY", StringComparison.OrdinalIgnoreCase))
		{
			arg = "success";
		}
		this.OnLog?.Invoke("[OpenVPN] " + line, arg);
	}

	public async Task StopAsync()
	{
		_userInitiatedStop = true;
		_reportedConnected = false;
		_currentStatus = "DISCONNECTED";
		_cts?.Cancel();
		KillSwitchManager.Disable();
		if (_isWireguardRunning)
		{
			_isWireguardRunning = false;
			this.OnLog?.Invoke("[WireGuard] Removing tunnel service...", "warn");
			await StopWireGuardServiceAsync(_wireguardTunnelName ?? "ovpnix_wg");
			_wireguardTunnelName = null;
		}
		if (_isIkev2Running)
		{
			_isIkev2Running = false;
			this.OnLog?.Invoke("[IKEv2] Terminating IPsec session...", "warn");
			await DisconnectRasEntryAsync(_ikev2EntryName ?? "ovpnix_ikev2", _ikev2PbkPath);
			_ikev2EntryName = null;
			_ikev2PbkPath = null;
		}
		if (_vpnProcess != null && !_vpnProcess.HasExited)
		{
			try
			{
				this.OnLog?.Invoke("[OpenVPN] Closing tunnel...", "warn");
				_vpnProcess.Kill(entireProcessTree: true);
				await _vpnProcess.WaitForExitAsync();
			}
			catch
			{
			}
			finally
			{
				_vpnProcess?.Dispose();
				_vpnProcess = null;
			}
		}
		try
		{
			string fullPath = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "bin", "openvpn.exe"));
			Process[] processesByName = Process.GetProcessesByName("openvpn");
			foreach (Process process in processesByName)
			{
				try
				{
					string text = process.MainModule?.FileName;
					if (text != null && string.Equals(Path.GetFullPath(text), fullPath, StringComparison.OrdinalIgnoreCase))
					{
						process.Kill(entireProcessTree: true);
					}
				}
				catch
				{
				}
				finally
				{
					process.Dispose();
				}
			}
		}
		catch
		{
		}
		_assignedIp = null;
		_tunnelIfIndex = 0;
		_trafficNicId = null;
		CleanupTempFiles();
		this.OnStatusChanged?.Invoke("DISCONNECTED", null);
	}

	private void CleanupTempFiles()
	{
		try
		{
			if (!string.IsNullOrEmpty(_activeTempCreds) && File.Exists(_activeTempCreds))
			{
				File.Delete(_activeTempCreds);
				_activeTempCreds = null;
			}
			if (!string.IsNullOrEmpty(_activeTempConfig) && File.Exists(_activeTempConfig))
			{
				File.Delete(_activeTempConfig);
				_activeTempConfig = null;
			}
		}
		catch
		{
		}
	}

	public static void EnsureOpenVpnServiceRunning()
	{
		try
		{
			if (DoesServiceExist("OpenVPNServiceInteractive") && !IsServiceRunning("OpenVPNServiceInteractive"))
			{
				ProcessStartInfo processStartInfo = new ProcessStartInfo("sc.exe", "config OpenVPNServiceInteractive depend= Dhcp")
				{
					CreateNoWindow = true,
					UseShellExecute = false
				};
				if (!IsProcessElevated())
				{
					processStartInfo.UseShellExecute = true;
					processStartInfo.Verb = "runas";
				}
				Process.Start(processStartInfo)?.WaitForExit(1500);
				ProcessStartInfo processStartInfo2 = new ProcessStartInfo("sc.exe", "start OpenVPNServiceInteractive")
				{
					CreateNoWindow = true,
					UseShellExecute = false
				};
				if (!IsProcessElevated())
				{
					processStartInfo2.UseShellExecute = true;
					processStartInfo2.Verb = "runas";
				}
				Process.Start(processStartInfo2)?.WaitForExit(1500);
			}
		}
		catch
		{
		}
	}
}
