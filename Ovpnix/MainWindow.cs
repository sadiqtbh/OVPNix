using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace Ovpnix;

public class MainWindow : Form
{
	public struct POINT
	{
		public int x;

		public int y;
	}

	public struct RECT
	{
		public int Left;

		public int Top;

		public int Right;

		public int Bottom;
	}

	public struct NCCALCSIZE_PARAMS
	{
		[MarshalAs(UnmanagedType.ByValArray, SizeConst = 3)]
		public RECT[] rgrc;

		public nint lppos;
	}

	public struct MINMAXINFO
	{
		public POINT ptReserved;

		public POINT ptMaxSize;

		public POINT ptMaxPosition;

		public POINT ptMinTrackSize;

		public POINT ptMaxTrackSize;
	}

	[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
	private struct NOTIFYICONDATA
	{
		public int cbSize;

		public nint hWnd;

		public int uID;

		public int uFlags;

		public int uCallbackMessage;

		public nint hIcon;

		[MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
		public string szTip;

		public int dwState;

		public int dwStateMask;

		[MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
		public string szInfo;

		public int uTimeoutOrVersion;

		[MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
		public string szInfoTitle;

		public int dwInfoFlags;

		public Guid guidItem;

		public nint hBalloonIcon;
	}

	private WebView2 _webView;

	private NotifyIcon _trayIcon;

	private VpnController _vpnController;

	private bool _closeToTray = true;

	private bool _isExiting;

	private bool _startHidden;

	private bool _lastAutoStart;

	private bool _shownOnce;

	private System.Windows.Forms.Timer _trafficTimer;

	private FileSystemWatcher? _inboxWatcher;

	private const int SW_RESTORE = 9;

	private const int SW_MAXIMIZE = 3;

	private const int SW_MINIMIZE = 6;

	private const int WM_NCLBUTTONDOWN = 161;

	private const int HT_CAPTION = 2;

	private bool _webInitStarted;

	private readonly object _proxyLock = new object();

	private ProxyEngine? _proxyEngine;

	private ProxyEngine? _gateway;

	private string[] _gatewayDns = new string[2] { "1.1.1.1", "1.0.0.1" };

	private CancellationTokenSource? _proxyCts;

	private const int ProxyPort = 18080;

	private const int GatewayPort = 18099;

	protected override CreateParams CreateParams
	{
		get
		{
			CreateParams createParams = base.CreateParams;
			createParams.Style |= 0x30000;
			return createParams;
		}
	}

	public MainWindow(bool startHidden = false)
	{
								_startHidden = startHidden;
		InitializeComponent();
		_vpnController = new VpnController();
		_trafficTimer = new System.Windows.Forms.Timer
		{
			Interval = 1000
		};
		_trafficTimer.Tick += delegate
		{
			object obj = _vpnController.SampleTraffic();
			if (obj != null)
			{
				PostWebMessage(obj);
			}
		};
		_trafficTimer.Start();
		_vpnController.OnLog += delegate(string text, string level)
		{
			PostWebMessage(new
			{
				action = "log",
				text = text,
				level = level
			});
		};
		_vpnController.OnStatusChanged += delegate(string status, object? info)
		{
			PostWebMessage(new
			{
				action = "statusChanged",
				status = status,
				info = info
			});
			if (status == "CONNECTED" && _vpnController.Plan.Mode == "apps")
			{
				StartGateway();
			}
			else if (status == "DISCONNECTED")
			{
				StopGateway();
			}
		};
		SystemProxy.RecoverIfStale();
	}

	[DllImport("user32.dll")]
	public static extern bool ReleaseCapture();

	[DllImport("user32.dll")]
	public static extern nint SendMessage(nint hWnd, int Msg, nint wParam, nint lParam);

	[DllImport("user32.dll")]
	public static extern bool ShowWindow(nint hWnd, int nCmdShow);

	protected override void SetVisibleCore(bool value)
	{
		if (_startHidden && !_shownOnce)
		{
			_shownOnce = true;
			if (!((Control)this).IsHandleCreated)
			{
				base.CreateHandle();
			}
			base.SetVisibleCore(false);
			((Control)this).BeginInvoke((Action)async delegate
			{
				await InitWebViewAsync();
			});
		}
		else
		{
			_shownOnce = true;
			base.SetVisibleCore(value);
		}
	}

	protected override void WndProc(ref Message m)
	{
						if (m.Msg == Program.WM_SHOW_OVPNIX)
		{
			ShowAndRestore();
			return;
		}
		if (m.Msg == 131 && m.WParam != (IntPtr)IntPtr.Zero)
		{
			if ((int)((Form)this).WindowState == 2)
			{
				Rectangle workingArea = Screen.FromHandle(((Control)this).Handle).WorkingArea;
				NCCALCSIZE_PARAMS structure = (NCCALCSIZE_PARAMS)Marshal.PtrToStructure(m.LParam, typeof(NCCALCSIZE_PARAMS));
				structure.rgrc[0].Left = workingArea.Left;
				structure.rgrc[0].Top = workingArea.Top;
				structure.rgrc[0].Right = workingArea.Right;
				structure.rgrc[0].Bottom = workingArea.Bottom;
				Marshal.StructureToPtr(structure, m.LParam, fDeleteOld: false);
				m.Result = IntPtr.Zero;
			}
			else
			{
				m.Result = IntPtr.Zero;
			}
			return;
		}
		if (m.Msg == 36)
		{
			base.WndProc(ref m);
			try
			{
				MINMAXINFO structure2 = (MINMAXINFO)Marshal.PtrToStructure(m.LParam, typeof(MINMAXINFO));
				Screen obj = Screen.FromHandle(((Control)this).Handle);
				Rectangle workingArea2 = obj.WorkingArea;
				Rectangle bounds = obj.Bounds;
				structure2.ptMaxPosition.x = Math.Abs(workingArea2.Left - bounds.Left);
				structure2.ptMaxPosition.y = Math.Abs(workingArea2.Top - bounds.Top);
				structure2.ptMaxSize.x = workingArea2.Width;
				structure2.ptMaxSize.y = workingArea2.Height;
				structure2.ptMaxTrackSize.x = workingArea2.Width;
				structure2.ptMaxTrackSize.y = workingArea2.Height;
				structure2.ptMinTrackSize.x = 880;
				structure2.ptMinTrackSize.y = 580;
				Marshal.StructureToPtr(structure2, m.LParam, fDeleteOld: true);
				m.Result = IntPtr.Zero;
				return;
			}
			catch
			{
			}
		}
		base.WndProc(ref m);
	}

	private void InitializeComponent()
	{
																																				((Control)this).Text = "ovpnix";
		((Form)this).FormBorderStyle = (FormBorderStyle)4;
		((Form)this).StartPosition = (FormStartPosition)1;
		((Form)this).Size = new Size(1100, 740);
		((Control)this).MinimumSize = new Size(880, 580);
		((Form)this).ShowInTaskbar = true;
		((Control)this).BackColor = Color.FromArgb(14, 17, 27);
		string text = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "icon.ico");
		if (File.Exists(text))
		{
			((Form)this).Icon = new Icon(text);
		}
		_webView = new WebView2
		{
			Dock = (DockStyle)5,
			DefaultBackgroundColor = Color.FromArgb(14, 17, 27)
		};
		((Control)this).Controls.Add((Control)(object)_webView);
		_trayIcon = new NotifyIcon
		{
			Text = "ovpnix — OpenVPN Your Connection Your Rules",
			Icon = (((Form)this).Icon ?? SystemIcons.Application),
			Visible = true
		};
		ContextMenuStrip val = new ContextMenuStrip();
		((ToolStrip)val).Items.Add("Open ovpnix", (Image)null, (EventHandler)delegate
		{
			ShowAndRestore();
		});
		((ToolStrip)val).Items.Add((ToolStripItem)new ToolStripSeparator());
		((ToolStrip)val).Items.Add("Disconnect", (Image)null, (EventHandler)async delegate
		{
			await _vpnController.StopAsync();
		});
		((ToolStrip)val).Items.Add("Exit ovpnix", (Image)null, (EventHandler)delegate
		{
			ForceExit();
		});
		_trayIcon.ContextMenuStrip = val;
		_trayIcon.DoubleClick += delegate
		{
			ShowAndRestore();
		};
		((Form)this).Load += MainWindow_Load;
		((Form)this).FormClosing += new FormClosingEventHandler(MainWindow_FormClosing);
		((Control)this).Resize += delegate
		{
									FormWindowState windowState = ((Form)this).WindowState;
			PostWebMessage(new
			{
				action = "windowStateChanged",
				state = windowState.ToString()
			});
		};
	}

	private async void MainWindow_Load(object? sender, EventArgs e)
	{
		await InitWebViewAsync();
	}

	private async Task InitWebViewAsync()
	{
		if (_webInitStarted)
		{
			return;
		}
		_webInitStarted = true;
		try
		{
			string text = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ovpnix", "WebView2Data");
			Directory.CreateDirectory(text);
			CoreWebView2Environment val = await CoreWebView2Environment.CreateAsync((string)null, text, (CoreWebView2EnvironmentOptions)null);
			await _webView.EnsureCoreWebView2Async(val);
			CoreWebView2Settings settings = _webView.CoreWebView2.Settings;
			settings.AreDefaultContextMenusEnabled = false;
			settings.AreBrowserAcceleratorKeysEnabled = false;
			settings.IsZoomControlEnabled = false;
			settings.IsStatusBarEnabled = false;
			settings.IsPinchZoomEnabled = false;
			settings.IsSwipeNavigationEnabled = false;
			settings.AreDevToolsEnabled = false;
			_webView.CoreWebView2.NavigationStarting += delegate(object? s2, CoreWebView2NavigationStartingEventArgs e2)
			{
				if (!e2.Uri.StartsWith("https://app.ovpnix/", StringComparison.OrdinalIgnoreCase))
				{
					e2.Cancel = true;
				}
			};
			_webView.CoreWebView2.NewWindowRequested += delegate(object? s2, CoreWebView2NewWindowRequestedEventArgs e2)
			{
				e2.Handled = true;
				OpenExternal(e2.Uri);
			};
			_webView.CoreWebView2.WebMessageReceived += CoreWebView2_WebMessageReceived;
			string text2 = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "www");
			if (Directory.Exists(text2))
			{
				_webView.CoreWebView2.SetVirtualHostNameToFolderMapping("app.ovpnix", text2, (CoreWebView2HostResourceAccessKind)1);
				_webView.CoreWebView2.Navigate("https://app.ovpnix/index.html");
			}
			else
			{
				MessageBox.Show("Web assets folder not found at: " + text2, "ovpnix Error", (MessageBoxButtons)0, (MessageBoxIcon)16);
			}
		}
		catch (Exception ex)
		{
			MessageBox.Show("Failed to initialize WebView2: " + ex.Message, "ovpnix Error", (MessageBoxButtons)0, (MessageBoxIcon)16);
		}
	}

	private async void CoreWebView2_WebMessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
	{
		_ = 2;
		try
		{
			string webMessageAsJson = e.WebMessageAsJson;
			using JsonDocument initialDoc = JsonDocument.Parse(webMessageAsJson);
			JsonElement rootElement = initialDoc.RootElement;
			using JsonDocument innerDoc = ((rootElement.ValueKind == JsonValueKind.String) ? JsonDocument.Parse(rootElement.GetString() ?? "{}") : null);
			if (innerDoc != null)
			{
				rootElement = innerDoc.RootElement;
			}
			if (!rootElement.TryGetProperty("action", out var value))
			{
				return;
			}
			string text = value.GetString() ?? "";
			rootElement.TryGetProperty("payload", out var value2);
			if (text == null)
			{
				return;
			}
			FormWindowState windowState;
			switch (text.Length)
			{
			default:
				goto end_IL_008f;
			case 14:
				switch (text[7])
				{
				case 'd':
					if (text == "saveCredential" && value2.ValueKind == JsonValueKind.Object)
					{
						JsonElement value13;
						string text2 = (value2.TryGetProperty("profileId", out value13) ? (value13.GetString() ?? "") : "");
						JsonElement value14;
						string text3 = (value2.TryGetProperty("username", out value14) ? (value14.GetString() ?? "") : "");
						JsonElement value15;
						string text4 = (value2.TryGetProperty("password", out value15) ? (value15.GetString() ?? "") : "");
						if (text2.Length > 0 && text3.Length > 0 && text4.Length > 0)
						{
							CredentialVault.Save(text2, text3, text4);
						}
					}
					break;
				case 'i':
					if (text == "windowMinimize")
					{
						((Form)this).WindowState = (FormWindowState)1;
					}
					break;
				case 'a':
					if (text == "windowMaximize")
					{
						if ((int)((Form)this).WindowState == 2)
						{
							((Form)this).WindowState = (FormWindowState)0;
						}
						else
						{
							((Form)this).WindowState = (FormWindowState)2;
						}
						MainWindow mainWindow = this;
						windowState = ((Form)this).WindowState;
						mainWindow.PostWebMessage(new
						{
							action = "windowStateChanged",
							state = windowState.ToString()
						});
					}
					break;
				}
				goto end_IL_008f;
			case 15:
				switch (text[0])
				{
				default:
					goto end_IL_008f;
				case 'q':
				{
					if (text == "queryCredential" && value2.ValueKind == JsonValueKind.Object && value2.TryGetProperty("profileId", out var value12))
					{
						string profileId = value12.GetString() ?? "";
						PostWebMessage(new
						{
							action = "credentialState",
							profileId = profileId,
							saved = CredentialVault.Has(profileId)
						});
					}
					goto end_IL_008f;
				}
				case 'p':
					if (text == "proxyDisconnect")
					{
						break;
					}
					goto end_IL_008f;
				}
				break;
			case 10:
				switch (text[0])
				{
				case 'w':
					if (text == "windowDrag")
					{
						ReleaseCapture();
						SendMessage(((Control)this).Handle, 161, 2, IntPtr.Zero);
					}
					break;
				case 'd':
					if (text == "disconnect")
					{
						await _vpnController.StopAsync();
					}
					break;
				}
				goto end_IL_008f;
			case 12:
				switch (text[0])
				{
				default:
					goto end_IL_008f;
				case 'w':
				{
					if (text == "windowResize" && (int)((Form)this).WindowState == 0 && value2.ValueKind == JsonValueKind.Object && value2.TryGetProperty("edge", out var value11))
					{
						int num = (value11.GetString() ?? "") switch
						{
							"left" => 10, 
							"right" => 11, 
							"top" => 12, 
							"topleft" => 13, 
							"topright" => 14, 
							"bottom" => 15, 
							"bottomleft" => 16, 
							"bottomright" => 17, 
							_ => 0, 
						};
						if (num != 0)
						{
							ReleaseCapture();
							SendMessage(((Control)this).Handle, 161, num, IntPtr.Zero);
						}
					}
					goto end_IL_008f;
				}
				case 's':
				{
					if (!(text == "saveSettings"))
					{
						return;
					}
					JsonElement value7;
					JsonElement jsonElement = ((value2.ValueKind == JsonValueKind.Object && value2.TryGetProperty("settings", out value7)) ? value7 : value2);
					if (jsonElement.ValueKind != JsonValueKind.Object)
					{
						return;
					}
					if (jsonElement.TryGetProperty("closeToTray", out var value8))
					{
						_closeToTray = value8.GetBoolean();
					}
					if (jsonElement.TryGetProperty("killSwitch", out var value9))
					{
						_vpnController.SetKillSwitch(value9.GetBoolean());
					}
					if (!jsonElement.TryGetProperty("autoStart", out var value10) || value2.ValueKind != JsonValueKind.Object)
					{
						return;
					}
					bool want = value10.GetBoolean();
					if (want != _lastAutoStart)
					{
						_lastAutoStart = want;
						if (!(await Task.Run(() => StartupManager.Set(want))))
						{
							PostWebMessage(new
							{
								action = "log",
								text = "[System] Could not change the Windows startup entry.",
								level = "warn"
							});
						}
					}
					goto end_IL_008f;
				}
				case 'p':
					if (text == "proxyConnect")
					{
						break;
					}
					goto end_IL_008f;
				case 'g':
					if (text == "gatewayCheck")
					{
						break;
					}
					goto end_IL_008f;
				}
				break;
			case 11:
				switch (text[0])
				{
				case 'w':
					if (text == "windowClose")
					{
						if (_closeToTray)
						{
							((Control)this).Hide();
							ShowTrayNotification("ovpnix", "ovpnix is still running in the background.");
						}
						else
						{
							ForceExit();
						}
					}
					break;
				case 'q':
					if (text == "queryStatus")
					{
						PostWebMessage(new
						{
							action = "statusQueryResponse",
							isRunning = _vpnController.IsRunning,
							status = _vpnController.CurrentStatus,
							assignedIp = _vpnController.AssignedIp
						});
					}
					break;
				}
				goto end_IL_008f;
			case 7:
				switch (text[0])
				{
				default:
					goto end_IL_008f;
				case 'o':
				{
					if (text == "openUrl" && value2.ValueKind == JsonValueKind.Object && value2.TryGetProperty("url", out var value6))
					{
						OpenExternal(value6.GetString() ?? "");
					}
					goto end_IL_008f;
				}
				case 'c':
					if (text == "connect")
					{
						await HandleConnectMessageAsync(value2);
					}
					goto end_IL_008f;
				case 'p':
					if (text == "pickApp")
					{
						break;
					}
					goto end_IL_008f;
				}
				break;
			case 13:
				switch (text[3])
				{
				case 'I':
					if (text == "setIpv6Shield")
					{
						JsonElement value22;
						bool on = value2.ValueKind == JsonValueKind.Object && value2.TryGetProperty("enabled", out value22) && value22.ValueKind == JsonValueKind.True;
						Task.Run(delegate
						{
							KillSwitchManager.SetIpv6Shield(on);
						});
					}
					break;
				case 'K':
				{
					if (text == "setKillSwitch" && value2.ValueKind == JsonValueKind.Object && value2.TryGetProperty("enabled", out var value21))
					{
						_vpnController.SetKillSwitch(value21.GetBoolean());
					}
					break;
				}
				}
				goto end_IL_008f;
			case 9:
				switch (text[1])
				{
				default:
					goto end_IL_008f;
				case 'i':
				{
					if (!(text == "pingHosts"))
					{
						return;
					}
					List<(string id, string host, int port, bool tcp)> items = new List<(string, string, int, bool)>();
					if (value2.ValueKind == JsonValueKind.Object && value2.TryGetProperty("items", out var value16) && value16.ValueKind == JsonValueKind.Array)
					{
						foreach (JsonElement item2 in value16.EnumerateArray())
						{
							JsonElement value17;
							string text5 = (item2.TryGetProperty("id", out value17) ? (value17.GetString() ?? "") : "");
							JsonElement value18;
							string text6 = (item2.TryGetProperty("host", out value18) ? (value18.GetString() ?? "") : "");
							int.TryParse(item2.TryGetProperty("port", out var value19) ? value19.GetString() : "", out var result);
							JsonElement value20;
							bool item = item2.TryGetProperty("tcp", out value20) && value20.ValueKind == JsonValueKind.True;
							if (text5.Length > 0 && text6.Length > 0)
							{
								items.Add((text5, text6, result, item));
							}
						}
					}
					Task.Run(async delegate
					{
						var results = await Task.WhenAll(Enumerable.Select(items, async delegate((string id, string host, int port, bool tcp) it)
						{
							var (id, _, _, _) = it;
							return new
							{
								id = id,
								ms = await NetTools.PingAsync(it.host, it.port, it.tcp)
							};
						}));
						PostWebMessage(new
						{
							action = "pingResult",
							results = results
						});
					});
					goto end_IL_008f;
				}
				case 'u':
					if (text == "queryWifi")
					{
						Task.Run(delegate
						{
							PostWebMessage(new
							{
								action = "wifiState",
								ssid = NetTools.CurrentSsid()
							});
						});
					}
					goto end_IL_008f;
				case 'r':
					if (text == "proxyTest")
					{
						break;
					}
					goto end_IL_008f;
				case 'a':
					if (text == "launchApp")
					{
						break;
					}
					goto end_IL_008f;
				}
				break;
			case 5:
				if (text == "ready")
				{
					MainWindow mainWindow2 = this;
					windowState = ((Form)this).WindowState;
					mainWindow2.PostWebMessage(new
					{
						action = "windowStateChanged",
						state = windowState.ToString()
					});
					PostWebMessage(new
					{
						action = "hostInfo",
						version = Application.ProductVersion
					});
					StartInboxWatcher();
					DeliverStartupFile();
				}
				goto end_IL_008f;
			case 16:
			{
				if (text == "deleteCredential" && value2.ValueKind == JsonValueKind.Object && value2.TryGetProperty("profileId", out var value5))
				{
					CredentialVault.Delete(value5.GetString() ?? "");
				}
				goto end_IL_008f;
			}
			case 8:
				if (text == "saveFile" && value2.ValueKind == JsonValueKind.Object)
				{
					JsonElement value3;
					string suggestedName = (value2.TryGetProperty("name", out value3) ? (value3.GetString() ?? "ovpnix-log.txt") : "ovpnix-log.txt");
					JsonElement value4;
					string content = (value2.TryGetProperty("content", out value4) ? (value4.GetString() ?? "") : "");
					SaveTextFile(suggestedName, content);
				}
				goto end_IL_008f;
			}
			HandleProxyMessage(text, value2);
			end_IL_008f:;
		}
		catch (Exception)
		{
		}
	}

	private async Task HandleConnectMessageAsync(JsonElement payload)
	{
		JsonElement value;
		string rawConfig = (payload.TryGetProperty("config", out value) ? (value.GetString() ?? "") : "");
		JsonElement value2;
		string server = (payload.TryGetProperty("server", out value2) ? (value2.GetString() ?? "") : "");
		JsonElement value3;
		string port = (payload.TryGetProperty("port", out value3) ? (value3.GetString() ?? "") : "");
		JsonElement value4;
		string text = (payload.TryGetProperty("protocol", out value4) ? (value4.GetString() ?? "") : "");
		if (string.IsNullOrWhiteSpace(text) && payload.TryGetProperty("proto", out var value5))
		{
			text = value5.GetString() ?? "openvpn-udp";
		}
		if (string.IsNullOrWhiteSpace(text))
		{
			text = "openvpn-udp";
		}
		JsonElement value6;
		string text2 = (payload.TryGetProperty("profileId", out value6) ? (value6.GetString() ?? "") : "");
		JsonElement value7;
		string text3 = (payload.TryGetProperty("username", out value7) ? value7.GetString() : null);
		JsonElement value8;
		string text4 = (payload.TryGetProperty("password", out value8) ? value8.GetString() : null);
		if ((string.IsNullOrWhiteSpace(text3) || string.IsNullOrWhiteSpace(text4)) && text2.Length > 0 && CredentialVault.TryLoad(text2, out string username, out string password))
		{
			text3 = username;
			text4 = password;
		}
		JsonElement value9;
		string driver = (payload.TryGetProperty("driver", out value9) ? (value9.GetString() ?? "wintun") : "wintun");
		JsonElement value10;
		bool killSwitch = payload.TryGetProperty("killSwitch", out value10) && value10.GetBoolean();
		JsonElement value11;
		bool dnsProtection = payload.TryGetProperty("dnsProtection", out value11) && value11.GetBoolean();
		JsonElement value12;
		string text5 = (payload.TryGetProperty("dnsProvider", out value12) ? (value12.GetString() ?? "cloudflare") : "cloudflare");
		JsonElement value13;
		VpnController.TunnelPlan tunnelPlan = new VpnController.TunnelPlan
		{
			Mode = (payload.TryGetProperty("tunnelMode", out value13) ? (value13.GetString() ?? "full") : "full")
		};
		if (payload.TryGetProperty("splitRules", out var value14) && value14.ValueKind == JsonValueKind.Array)
		{
			foreach (JsonElement item in value14.EnumerateArray())
			{
				if (item.ValueKind == JsonValueKind.String)
				{
					tunnelPlan.Rules.Add(item.GetString() ?? "");
				}
			}
		}
		if (tunnelPlan.Mode != "full" && tunnelPlan.Mode != "apps" && tunnelPlan.Mode != "only" && tunnelPlan.Mode != "bypass")
		{
			tunnelPlan.Mode = "full";
		}
		_vpnController.Plan = tunnelPlan;
		_gatewayDns = DnsServersFor(text5);
		await _vpnController.StartAsync(text, rawConfig, server, port, text3, text4, driver, killSwitch, dnsProtection, text5);
	}

	private static void OpenExternal(string url)
	{
		if (!Uri.TryCreate(url, UriKind.Absolute, out Uri result) || (result.Scheme != Uri.UriSchemeHttps && result.Scheme != Uri.UriSchemeHttp && result.Scheme != Uri.UriSchemeMailto))
		{
			return;
		}
		try
		{
			Process.Start(new ProcessStartInfo(result.AbsoluteUri)
			{
				UseShellExecute = true
			});
		}
		catch
		{
		}
	}

	private void SaveTextFile(string suggestedName, string content)
	{
																string suggestedName2 = suggestedName;
		string content2 = content;
		if (((Control)this).InvokeRequired)
		{
			((Control)this).BeginInvoke((Action)delegate
			{
				SaveTextFile(suggestedName2, content2);
			});
			return;
		}
		try
		{
			SaveFileDialog val = new SaveFileDialog
			{
				FileName = Path.GetFileName(suggestedName2),
				Filter = "Text file (*.txt)|*.txt|All files (*.*)|*.*",
				Title = "Export log"
			};
			try
			{
				if ((int)((CommonDialog)val).ShowDialog((IWin32Window)(object)this) == 1)
				{
					File.WriteAllText(((FileDialog)val).FileName, content2, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
					PostWebMessage(new
					{
						action = "toast",
						text = "Log saved."
					});
				}
			}
			finally
			{
				((IDisposable)val)?.Dispose();
			}
		}
		catch (Exception ex)
		{
			PostWebMessage(new
			{
				action = "toast",
				text = "Could not save the file: " + ex.Message
			});
		}
	}

	private void DeliverStartupFile()
	{
		string startupConfigFile = Program.StartupConfigFile;
		if (startupConfigFile != null)
		{
			Program.StartupConfigFile = null;
			DeliverConfigFile(startupConfigFile, deleteAfter: false);
		}
	}

	private void DeliverConfigFile(string path, bool deleteAfter)
	{
		try
		{
			FileInfo fileInfo = new FileInfo(path);
			if (fileInfo.Exists && fileInfo.Length <= 2097152)
			{
				string text = Path.GetFileName(path);
				int num = text.IndexOf("__", StringComparison.Ordinal);
				if (deleteAfter && num == 32)
				{
					text = text.Substring(34);
				}
				string content = File.ReadAllText(path);
				PostWebMessage(new
				{
					action = "importFile",
					name = text,
					content = content
				});
				if (deleteAfter)
				{
					File.Delete(path);
				}
			}
		}
		catch
		{
		}
	}

	private void StartInboxWatcher()
	{
		if (_inboxWatcher != null)
		{
			return;
		}
		try
		{
			string inboxDir = Program.InboxDir;
			string[] files = Directory.GetFiles(inboxDir);
			foreach (string path in files)
			{
				DeliverConfigFile(path, deleteAfter: true);
			}
			_inboxWatcher = new FileSystemWatcher(inboxDir)
			{
				EnableRaisingEvents = true
			};
			_inboxWatcher.Created += async delegate(object s, FileSystemEventArgs e)
			{
				await Task.Delay(300);
				DeliverConfigFile(e.FullPath, deleteAfter: true);
			};
		}
		catch
		{
		}
	}

	public void PostWebMessage(object obj)
	{
		object obj2 = obj;
		if (_webView == null || _webView.CoreWebView2 == null)
		{
			return;
		}
		try
		{
			if (((Control)this).InvokeRequired)
			{
				((Control)this).BeginInvoke((Action)delegate
				{
					PostWebMessage(obj2);
				});
			}
			else
			{
				string text = JsonSerializer.Serialize(obj2);
				_webView.CoreWebView2.PostWebMessageAsJson(text);
			}
		}
		catch
		{
		}
	}

	private void ShowAndRestore()
	{
						if (((Control)this).InvokeRequired)
		{
			((Control)this).BeginInvoke((Action)ShowAndRestore);
			return;
		}
		((Control)this).Show();
		if ((int)((Form)this).WindowState == 1)
		{
			ShowWindow(((Control)this).Handle, 9);
		}
		((Form)this).ShowInTaskbar = true;
		((Control)this).BringToFront();
		((Form)this).Activate();
	}

	private void ForceExit()
	{
		_isExiting = true;
		_trayIcon.Visible = false;
		StopAllProxies();
		try
		{
			Task.Run(() => _vpnController.StopAsync()).Wait(4000);
		}
		catch
		{
		}
		Application.Exit();
	}

	private void MainWindow_FormClosing(object? sender, FormClosingEventArgs e)
	{
		if (!_isExiting && _closeToTray)
		{
			((CancelEventArgs)(object)e).Cancel = true;
			((Control)this).Hide();
			ShowTrayNotification("ovpnix", "ovpnix is still running in the background.");
			return;
		}
		_trayIcon.Visible = false;
		StopAllProxies();
		try
		{
			Task.Run(() => _vpnController.StopAsync()).Wait(4000);
		}
		catch
		{
		}
	}

	private void ShowTrayNotification(string title, string text)
	{
						try
		{
			FieldInfo? field = typeof(NotifyIcon).GetField("id", BindingFlags.Instance | BindingFlags.NonPublic);
			FieldInfo field2 = typeof(NotifyIcon).GetField("window", BindingFlags.Instance | BindingFlags.NonPublic);
			int uID = (int)(field?.GetValue(_trayIcon) ?? ((object)1));
			NativeWindow val = (NativeWindow)(field2?.GetValue(_trayIcon));
			nint num = (val != null ? val.Handle : IntPtr.Zero);
			if (num != IntPtr.Zero && _trayIcon.Icon != null)
			{
				NOTIFYICONDATA lpData = default(NOTIFYICONDATA);
				lpData.cbSize = Marshal.SizeOf<NOTIFYICONDATA>();
				lpData.hWnd = num;
				lpData.uID = uID;
				lpData.uFlags = 16;
				lpData.szInfoTitle = title;
				lpData.szInfo = text;
				lpData.dwInfoFlags = 36;
				lpData.hBalloonIcon = _trayIcon.Icon.Handle;
				if (Shell_NotifyIcon(1, ref lpData))
				{
					return;
				}
			}
		}
		catch
		{
		}
		try
		{
			_trayIcon.ShowBalloonTip(2000, title, text, (ToolTipIcon)0);
		}
		catch
		{
		}
	}

	[DllImport("shell32.dll", CharSet = CharSet.Unicode)]
	private static extern bool Shell_NotifyIcon(int dwMessage, ref NOTIFYICONDATA lpData);

	private static string PS(JsonElement p, string n)
	{
		if (p.ValueKind != JsonValueKind.Object || !p.TryGetProperty(n, out var value))
		{
			return "";
		}
		if (value.ValueKind != JsonValueKind.String)
		{
			if (value.ValueKind != JsonValueKind.Number)
			{
				return "";
			}
			return value.ToString();
		}
		return value.GetString() ?? "";
	}

	private static bool PB(JsonElement p, string n, bool def = false)
	{
		if (p.ValueKind != JsonValueKind.Object || !p.TryGetProperty(n, out var value))
		{
			return def;
		}
		if (value.ValueKind != JsonValueKind.True)
		{
			if (value.ValueKind != JsonValueKind.False)
			{
				return def;
			}
			return false;
		}
		return true;
	}

	private void LogMsg(string text, string level)
	{
		PostWebMessage(new
		{
			action = "log",
			text = text,
			level = level
		});
	}

	private static string[] DnsServersFor(string provider)
	{
		return (provider ?? "").ToLowerInvariant() switch
		{
			"google" => new string[2] { "8.8.8.8", "8.8.4.4" }, 
			"quad9" => new string[1] { "9.9.9.9" }, 
			"adguard" => new string[2] { "94.140.14.14", "94.140.15.15" }, 
			"cloudflare-security" => new string[2] { "1.1.1.2", "1.0.0.2" }, 
			"cloudflare-family" => new string[2] { "1.1.1.3", "1.0.0.3" }, 
			_ => new string[2] { "1.1.1.1", "1.0.0.1" }, 
		};
	}

	private UpstreamProxy? ReadUpstream(JsonElement p)
	{
		string text = PS(p, "host").Trim();
		if (!int.TryParse(PS(p, "port"), out var result) || result < 1 || result > 65535 || text.Length == 0)
		{
			return null;
		}
		string text2 = PS(p, "user");
		string text3 = PS(p, "pass");
		string text4 = PS(p, "id");
		if (text2.Length > 0 && text3.Length == 0 && text4.Length > 0 && CredentialVault.TryLoad("proxy-" + text4, out string username, out string password))
		{
			text2 = username;
			text3 = password;
		}
		return new UpstreamProxy(UpstreamProxy.ParseKind(PS(p, "type")), text, result, (text2.Length > 0) ? text2 : null, (text2.Length > 0) ? text3 : null);
	}

	private void HandleProxyMessage(string action, JsonElement payload)
	{
																switch (action)
		{
		case "proxyTest":
		{
			string tag = PS(payload, "tag");
			UpstreamProxy up = ReadUpstream(payload);
			if (up == null)
			{
				PostWebMessage(new
				{
					action = "proxyTestResult",
					tag = tag,
					result = new
					{
						reachable = false,
						error = "Enter a valid host and port first."
					}
				});
				break;
			}
			Task.Run(async delegate
			{
				using CancellationTokenSource cts = new CancellationTokenSource(TimeSpan.FromSeconds(40.0));
				Dictionary<string, object> result;
				try
				{
					result = await ProxyTester.RunAsync(up, cts.Token);
				}
				catch (Exception ex)
				{
					result = new Dictionary<string, object>
					{
						["reachable"] = false,
						["error"] = ProxyEngine.ShortError(ex)
					};
				}
				PostWebMessage(new
				{
					action = "proxyTestResult",
					tag = tag,
					result = result
				});
			});
			break;
		}
		case "proxyConnect":
		{
			string id = PS(payload, "id");
			UpstreamProxy up2 = ReadUpstream(payload);
			bool sys = PB(payload, "systemProxy", def: true);
			bool bypass = PB(payload, "bypassLocal", def: true);
			bool pretest = PB(payload, "pretest", def: true);
			if (up2 == null)
			{
				PostWebMessage(new
				{
					action = "proxyStatus",
					state = "error",
					id = id,
					error = "This proxy has no valid host or port."
				});
				break;
			}
			Task.Run(() => ConnectProxyAsync(id, up2, sys, bypass, pretest));
			break;
		}
		case "proxyDisconnect":
			StopProxy(announce: true);
			break;
		case "pickApp":
		{
			OpenFileDialog val = new OpenFileDialog
			{
				Title = "Choose a program",
				Filter = "Programs (*.exe)|*.exe",
				CheckFileExists = true
			};
			try
			{
				if ((int)((CommonDialog)val).ShowDialog((IWin32Window)(object)this) == 1)
				{
					PostWebMessage(new
					{
						action = "appPicked",
						name = Path.GetFileNameWithoutExtension(((FileDialog)val).FileName),
						path = ((FileDialog)val).FileName
					});
				}
				break;
			}
			finally
			{
				((IDisposable)val)?.Dispose();
			}
		}
		case "launchApp":
		{
			string path = PS(payload, "path");
			string via = PS(payload, "via");
			int port;
			lock (_proxyLock)
			{
				port = ((!(via == "proxy")) ? (_gateway?.Port ?? 0) : (_proxyEngine?.Port ?? 0));
			}
			if (port == 0)
			{
				PostWebMessage(new
				{
					action = "toast",
					text = ((via == "proxy") ? "Connect a proxy first." : "Connect the VPN in App tunnel mode first.")
				});
				break;
			}
			Task.Run(delegate
			{
				var (flag, text) = AppLauncher.Launch(path, port, LogMsg);
				PostWebMessage(new
				{
					action = "toast",
					text = text
				});
				if (flag)
				{
					LogMsg("[Apps] Started " + Path.GetFileName(path) + " through " + ((via == "proxy") ? "the proxy" : "the VPN") + " (127.0.0.1:" + port + ").", "info");
				}
			});
			break;
		}
		case "gatewayCheck":
		{
			int port2;
			lock (_proxyLock)
			{
				port2 = _gateway?.Port ?? 0;
			}
			if (port2 == 0)
			{
				PostWebMessage(new
				{
					action = "gatewayCheckResult",
					result = new
					{
						ok = false,
						error = "The app tunnel is not running. Connect the VPN in App tunnel mode first."
					}
				});
				break;
			}
			Task.Run(async delegate
			{
				using CancellationTokenSource cancellationTokenSource = new CancellationTokenSource(TimeSpan.FromSeconds(30.0));
				Dictionary<string, object> result2 = await ProxyTester.CheckGatewayAsync(port2, cancellationTokenSource.Token);
				PostWebMessage(new
				{
					action = "gatewayCheckResult",
					result = result2
				});
			});
			break;
		}
		}
	}

	private async Task ConnectProxyAsync(string id, UpstreamProxy up, bool systemProxy, bool bypassLocal, bool pretest)
	{
		StopProxy(announce: false);
		PostWebMessage(new
		{
			action = "proxyStatus",
			state = "connecting",
			id = id
		});
		Dictionary<string, object> dictionary = new Dictionary<string, object>();
		if (pretest)
		{
			LogMsg("[Proxy] Checking " + up.Label + " before connecting…", "info");
			using (CancellationTokenSource cts = new CancellationTokenSource(TimeSpan.FromSeconds(40.0)))
			{
				try
				{
					dictionary = await ProxyTester.RunAsync(up, cts.Token);
				}
				catch (Exception ex)
				{
					dictionary = new Dictionary<string, object>
					{
						["reachable"] = false,
						["error"] = ProxyEngine.ShortError(ex)
					};
				}
			}
			if (!dictionary.TryGetValue("reachable", out var value) || !(value is bool) || !(bool)value || (dictionary.TryGetValue("authOk", out var value2) && value2 is bool && !(bool)value2) || ((!dictionary.TryGetValue("http", out var value3) || !(value3 is bool) || !(bool)value3) && (!dictionary.TryGetValue("https", out var value4) || !(value4 is bool) || !(bool)value4)))
			{
				object value5;
				string text2 = ((dictionary.TryGetValue("error", out value5) && value5 is string text) ? text : "The proxy did not respond.");
				LogMsg("[Proxy] Not connected: " + text2, "error");
				PostWebMessage(new
				{
					action = "proxyStatus",
					state = "error",
					id = id,
					error = text2
				});
				PostWebMessage(new
				{
					action = "proxyTestResult",
					tag = "connect:" + id,
					result = dictionary
				});
				return;
			}
		}
		try
		{
			ProxyEngine proxyEngine = new ProxyEngine(up, null, null, LogMsg);
			proxyEngine.Start(18080);
			lock (_proxyLock)
			{
				_proxyEngine = proxyEngine;
			}
			if (systemProxy)
			{
				try
				{
					SystemProxy.Enable(proxyEngine.Port, bypassLocal);
				}
				catch (Exception ex2)
				{
					LogMsg("[Proxy] Could not set the Windows proxy: " + ex2.Message, "warn");
					systemProxy = false;
				}
			}
			LogMsg("[Proxy] Connected through " + up.Label + (systemProxy ? ". Windows now uses it for proxy-aware apps." : (". Apps must be pointed at 127.0.0.1:" + proxyEngine.Port + " to use it.")), "success");
			PostWebMessage(new
			{
				action = "proxyStatus",
				state = "connected",
				id = id,
				port = proxyEngine.Port,
				systemProxy = systemProxy,
				label = up.Label
			});
			if (pretest)
			{
				PostWebMessage(new
				{
					action = "proxyTestResult",
					tag = "connect:" + id,
					result = dictionary
				});
			}
		}
		catch (Exception ex3)
		{
			LogMsg("[Proxy] Could not start the local proxy: " + ex3.Message, "error");
			PostWebMessage(new
			{
				action = "proxyStatus",
				state = "error",
				id = id,
				error = ex3.Message
			});
		}
	}

	private void StopProxy(bool announce)
	{
		ProxyEngine proxyEngine;
		lock (_proxyLock)
		{
			proxyEngine = _proxyEngine;
			_proxyEngine = null;
		}
		if (proxyEngine != null || announce)
		{
			try
			{
				proxyEngine?.Dispose();
			}
			catch
			{
			}
			SystemProxy.Restore();
			if (announce)
			{
				LogMsg("[Proxy] Disconnected. Windows proxy settings were put back.", "warn");
				PostWebMessage(new
				{
					action = "proxyStatus",
					state = "disconnected"
				});
			}
		}
	}

	private void StartGateway()
	{
		StopGateway();
		try
		{
			ProxyEngine proxyEngine = new ProxyEngine(null, () => _vpnController.TunnelInterfaceIndex, _gatewayDns, LogMsg);
			proxyEngine.Start(18099);
			lock (_proxyLock)
			{
				_gateway = proxyEngine;
			}
			LogMsg("[Apps] App tunnel ready on 127.0.0.1:" + proxyEngine.Port + ". Start apps from the Proxy page to send them through the VPN.", "success");
			PostWebMessage(new
			{
				action = "gatewayStatus",
				state = "on",
				port = proxyEngine.Port
			});
		}
		catch (Exception ex)
		{
			LogMsg("[Apps] Could not start the app tunnel: " + ex.Message, "error");
		}
	}

	private void StopGateway()
	{
		ProxyEngine gateway;
		lock (_proxyLock)
		{
			gateway = _gateway;
			_gateway = null;
		}
		if (gateway != null)
		{
			try
			{
				gateway.Dispose();
			}
			catch
			{
			}
			PostWebMessage(new
			{
				action = "gatewayStatus",
				state = "off"
			});
		}
	}

	private void StopAllProxies()
	{
		try
		{
			StopGateway();
		}
		catch
		{
		}
		try
		{
			StopProxy(announce: false);
		}
		catch
		{
		}
		try
		{
			SystemProxy.Restore();
		}
		catch
		{
		}
	}
}
