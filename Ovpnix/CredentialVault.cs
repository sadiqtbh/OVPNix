using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace Ovpnix;

internal static class CredentialVault
{
	private struct DATA_BLOB
	{
		public int cbData;

		public nint pbData;
	}

	private const int CRYPTPROTECT_UI_FORBIDDEN = 1;

	private static string VaultDir
	{
		get
		{
			string text = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ovpnix", "vault");
			Directory.CreateDirectory(text);
			return text;
		}
	}

	[DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
	private static extern bool CryptProtectData(ref DATA_BLOB pDataIn, string? szDataDescr, nint pOptionalEntropy, nint pvReserved, nint pPromptStruct, int dwFlags, out DATA_BLOB pDataOut);

	[DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
	private static extern bool CryptUnprotectData(ref DATA_BLOB pDataIn, nint ppszDataDescr, nint pOptionalEntropy, nint pvReserved, nint pPromptStruct, int dwFlags, out DATA_BLOB pDataOut);

	[DllImport("kernel32.dll")]
	private static extern nint LocalFree(nint hMem);

	private static string FileFor(string profileId)
	{
		StringBuilder stringBuilder = new StringBuilder();
		foreach (char c in profileId)
		{
			stringBuilder.Append((char.IsLetterOrDigit(c) || c == '-' || c == '_') ? c : '_');
		}
		return Path.Combine(VaultDir, stringBuilder?.ToString() + ".bin");
	}

	public static void Save(string profileId, string username, string password)
	{
		if (string.IsNullOrWhiteSpace(profileId))
		{
			return;
		}
		byte[] array = JsonSerializer.SerializeToUtf8Bytes(new
		{
			u = username,
			p = password
		});
		nint num = Marshal.AllocHGlobal(array.Length);
		try
		{
			Marshal.Copy(array, 0, num, array.Length);
			DATA_BLOB dATA_BLOB = default(DATA_BLOB);
			dATA_BLOB.cbData = array.Length;
			dATA_BLOB.pbData = num;
			DATA_BLOB pDataIn = dATA_BLOB;
			if (!CryptProtectData(ref pDataIn, "ovpnix", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 1, out var pDataOut))
			{
				return;
			}
			try
			{
				byte[] array2 = new byte[pDataOut.cbData];
				Marshal.Copy(pDataOut.pbData, array2, 0, pDataOut.cbData);
				File.WriteAllBytes(FileFor(profileId), array2);
			}
			finally
			{
				LocalFree(pDataOut.pbData);
			}
		}
		finally
		{
			Array.Clear(array);
			Marshal.FreeHGlobal(num);
		}
	}

	public static bool TryLoad(string profileId, out string username, out string password)
	{
		username = "";
		password = "";
		try
		{
			string path = FileFor(profileId);
			if (!File.Exists(path))
			{
				return false;
			}
			byte[] array = File.ReadAllBytes(path);
			nint num = Marshal.AllocHGlobal(array.Length);
			try
			{
				Marshal.Copy(array, 0, num, array.Length);
				DATA_BLOB dATA_BLOB = default(DATA_BLOB);
				dATA_BLOB.cbData = array.Length;
				dATA_BLOB.pbData = num;
				DATA_BLOB pDataIn = dATA_BLOB;
				if (!CryptUnprotectData(ref pDataIn, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 1, out var pDataOut))
				{
					return false;
				}
				try
				{
					byte[] array2 = new byte[pDataOut.cbData];
					Marshal.Copy(pDataOut.pbData, array2, 0, pDataOut.cbData);
					using JsonDocument jsonDocument = JsonDocument.Parse(array2);
					username = jsonDocument.RootElement.GetProperty("u").GetString() ?? "";
					password = jsonDocument.RootElement.GetProperty("p").GetString() ?? "";
					Array.Clear(array2);
					return username.Length > 0 && password.Length > 0;
				}
				finally
				{
					LocalFree(pDataOut.pbData);
				}
			}
			finally
			{
				Marshal.FreeHGlobal(num);
			}
		}
		catch
		{
			return false;
		}
	}

	public static bool Has(string profileId)
	{
		try
		{
			return File.Exists(FileFor(profileId));
		}
		catch
		{
			return false;
		}
	}

	public static void Delete(string profileId)
	{
		try
		{
			string path = FileFor(profileId);
			if (File.Exists(path))
			{
				File.Delete(path);
			}
		}
		catch
		{
		}
	}
}
