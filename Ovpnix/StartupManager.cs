using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Text;
using Microsoft.Win32;

namespace Ovpnix;

internal static class StartupManager
{
	private const string TaskName = "ovpnix autostart";

	[DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
	private static extern int GetCurrentPackageFamilyName(ref int length, StringBuilder? name);

	private static string? PackageFamilyName()
	{
		try
		{
			int length = 0;
			if (GetCurrentPackageFamilyName(ref length, null) != 122)
			{
				return null;
			}
			StringBuilder stringBuilder = new StringBuilder(length);
			return (GetCurrentPackageFamilyName(ref length, stringBuilder) == 0) ? stringBuilder.ToString() : null;
		}
		catch
		{
			return null;
		}
	}

	public static bool IsEnabled()
	{
		return Run("/Query /TN \"ovpnix autostart\"") == 0;
	}

	public static bool Set(bool enable)
	{
		try
		{
			try
			{
				using RegistryKey registryKey = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Run", writable: true);
				registryKey?.DeleteValue("ovpnix", throwOnMissingValue: false);
			}
			catch
			{
			}
			if (!enable)
			{
				Run("/Delete /TN \"ovpnix autostart\" /F");
				return true;
			}
			string str = Environment.UserDomainName + "\\" + Environment.UserName;
			string text = PackageFamilyName();
			string str2;
			string str3;
			if (text != null)
			{
				str2 = "explorer.exe";
				str3 = "shell:AppsFolder\\" + text + "!App";
			}
			else
			{
				str2 = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "ovpnix.exe");
				str3 = "--minimized";
			}
			string contents = $"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{SecurityElement.Escape(str)}</UserId></LogonTrigger></Triggers>\n  <Principals><Principal id=\"Author\"><UserId>{SecurityElement.Escape(str)}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\n  <Settings>\n    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n    <AllowStartOnDemand>true</AllowStartOnDemand>\n    <Enabled>true</Enabled>\n  </Settings>\n  <Actions Context=\"Author\"><Exec><Command>{SecurityElement.Escape(str2)}</Command><Arguments>{SecurityElement.Escape(str3)}</Arguments></Exec></Actions>\n</Task>";
			string text2 = Path.Combine(Path.GetTempPath(), "ovpnix-task-" + Guid.NewGuid().ToString("N") + ".xml");
			File.WriteAllText(text2, contents, Encoding.Unicode);
			try
			{
				return Run("/Create /TN \"ovpnix autostart\" /XML \"" + text2 + "\" /F") == 0;
			}
			finally
			{
				try
				{
					File.Delete(text2);
				}
				catch
				{
				}
			}
		}
		catch
		{
			return false;
		}
	}

	private static int Run(string args)
	{
		try
		{
			using Process process = Process.Start(new ProcessStartInfo("schtasks.exe", args)
			{
				CreateNoWindow = true,
				UseShellExecute = false,
				RedirectStandardOutput = true,
				RedirectStandardError = true
			});
			if (process == null)
			{
				return -1;
			}
			process.StandardOutput.ReadToEnd();
			process.StandardError.ReadToEnd();
			if (!process.WaitForExit(8000))
			{
				return -1;
			}
			return process.ExitCode;
		}
		catch
		{
			return -1;
		}
	}
}
