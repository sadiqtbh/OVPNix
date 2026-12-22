using System;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

namespace Ovpnix;

internal static class Program
{
	private static Mutex? _mutex;

	public const int HWND_BROADCAST = 65535;

	public static readonly uint WM_SHOW_OVPNIX = RegisterWindowMessage("OVPNIX_RESTORE_SHOW_APP");

	public static string InboxDir
	{
		get
		{
			string text = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ovpnix", "inbox");
			Directory.CreateDirectory(text);
			return text;
		}
	}

	public static string? StartupConfigFile { get; internal set; }

	[DllImport("user32.dll", CharSet = CharSet.Auto, SetLastError = true)]
	public static extern uint RegisterWindowMessage(string lpString);

	[DllImport("user32.dll")]
	public static extern bool PostMessage(nint hWnd, uint Msg, nint wParam, nint lParam);

	private static string? FindConfigArg(string[] args)
	{
		foreach (string text in args)
		{
			if (!text.StartsWith("--"))
			{
				string text2 = Path.GetExtension(text).ToLowerInvariant();
				if ((text2 == ".ovpn" || text2 == ".conf") && File.Exists(text))
				{
					return Path.GetFullPath(text);
				}
			}
		}
		return null;
	}

	[STAThread]
	private static void Main(string[] args)
	{
		_mutex = new Mutex(initiallyOwned: true, "Global\\Ovpnix_SingleInstance_App", out var createdNew);
		string text = FindConfigArg(args);
		if (!createdNew)
		{
			if (text != null)
			{
				try
				{
					string destFileName = Path.Combine(InboxDir, Guid.NewGuid().ToString("N") + "__" + Path.GetFileName(text));
					File.Copy(text, destFileName, overwrite: true);
				}
				catch
				{
				}
			}
			PostMessage(65535, WM_SHOW_OVPNIX, IntPtr.Zero, IntPtr.Zero);
		}
		else
		{
			StartupConfigFile = text;
			bool startHidden = args.Any((string a) => a.Equals("--minimized", StringComparison.OrdinalIgnoreCase)) && text == null;
			ApplicationConfiguration.Initialize();
			Application.Run((Form)(object)new MainWindow(startHidden));
			GC.KeepAlive(_mutex);
		}
	}
}
