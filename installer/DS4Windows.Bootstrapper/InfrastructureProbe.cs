using Microsoft.Win32;
using System;
using System.Diagnostics;
using System.IO;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

namespace DS4Windows.Bootstrapper
{
    internal static class InfrastructureProbe
    {
        private const string ExpectedMarker = "VIIPER-0.1.9-rc4.6.7+USBIP-COMPATIBLE";
        private const string ExpectedViiperVersion = "0.1.9-rc4.6.7";
        private const string ExpectedViiperHash = "A6E21485CD7A48CA9A986AB74CB324E27541DBFF8C25A4FF754000010544FA46";
        private static readonly Version MinimumUsbipVersion =
            new Version(0, 9, 7, 7);

        internal static bool IsHealthy()
        {
            try
            {
                var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                var viiper = Path.Combine(programFiles, "DS4Windows", "VIIPER", "viiper.exe");
                var usbip = Path.Combine(programFiles, "USBip", "usbip.exe");
                if (!File.Exists(viiper) || !File.Exists(usbip)) return false;

                if (!VersionMatches(viiper, ExpectedViiperVersion) ||
                    !HashMatches(viiper, ExpectedViiperHash) ||
                    !UsbipVersionMatches(usbip) ||
                    !UsbipExecutableIsTrusted(usbip))
                {
                    return false;
                }

                if (!DriverSignatureMatches("usbip2_ude") ||
                    !DriverSignatureMatches("usbip2_filter"))
                {
                    return false;
                }

                using (var machine = RegistryKey.OpenBaseKey(
                           RegistryHive.LocalMachine,
                           RegistryView.Registry64))
                using (var key = machine.OpenSubKey(@"SOFTWARE\DS4Windows"))
                {
                    if (!string.Equals(key?.GetValue("InfrastructureVersion") as string,
                            ExpectedMarker, StringComparison.Ordinal) ||
                        !string.Equals(key?.GetValue("InfrastructureState") as string,
                            "Ready", StringComparison.Ordinal))
                    {
                        return false;
                    }
                }

                using (var process = Process.Start(new ProcessStartInfo(usbip, "port")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WindowStyle = ProcessWindowStyle.Hidden,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                }))
                {
                    if (process == null) return false;

                    // usbip can emit enough diagnostics to fill a redirected
                    // pipe. Drain both streams while it runs so health probing
                    // cannot deadlock the installer UI.
                    var stdout = new StringBuilder();
                    var stderr = new StringBuilder();
                    process.OutputDataReceived += (_, e) =>
                    {
                        if (e.Data != null) stdout.AppendLine(e.Data);
                    };
                    process.ErrorDataReceived += (_, e) =>
                    {
                        if (e.Data != null) stderr.AppendLine(e.Data);
                    };
                    process.BeginOutputReadLine();
                    process.BeginErrorReadLine();
                    if (!process.WaitForExit(10000))
                    {
                        try { process.Kill(); } catch { }
                        return false;
                    }
                    process.WaitForExit();
                    if (!IsCompatibleUsbipProbe(process.ExitCode,
                            stdout.ToString() + Environment.NewLine +
                            stderr.ToString()))
                    {
                        return false;
                    }
                }
                return ViiperApiReady();
            }
            catch { return false; }
        }

        internal static bool IsCompatibleUsbipProbe(int exitCode,
            string diagnostic)
        {
            if (exitCode != 0) return false;
            var text = diagnostic ?? string.Empty;
            return text.IndexOf("ABI mismatch",
                       StringComparison.OrdinalIgnoreCase) < 0 &&
                   text.IndexOf("unexpected size",
                       StringComparison.OrdinalIgnoreCase) < 0 &&
                   text.IndexOf("specified conversion is not valid",
                       StringComparison.OrdinalIgnoreCase) < 0 &&
                   text.IndexOf("invalid structure size",
                       StringComparison.OrdinalIgnoreCase) < 0;
        }

        private static bool VersionMatches(string path, string expected)
        {
            var info = FileVersionInfo.GetVersionInfo(path);
            var value = string.IsNullOrWhiteSpace(info.ProductVersion) ? info.FileVersion : info.ProductVersion;
            return !string.IsNullOrWhiteSpace(value) &&
                (string.Equals(value, expected, StringComparison.OrdinalIgnoreCase) ||
                 value.StartsWith(expected + ".", StringComparison.OrdinalIgnoreCase));
        }

        private static bool UsbipVersionMatches(string path)
        {
            string text = FileVersionInfo.GetVersionInfo(path).ProductVersion;
            Version version = Version.TryParse(text, out Version parsed)
                ? parsed : null;
            return version != null && version >= MinimumUsbipVersion;
        }

        private static bool UsbipExecutableIsTrusted(string path)
        {
            FileVersionInfo info = FileVersionInfo.GetVersionInfo(path);
            string signer = ReadAuthenticodeSigner(path);
            return string.Equals(info.ProductName, "USBip",
                       StringComparison.OrdinalIgnoreCase) &&
                   string.Equals(info.CompanyName, "usbip-win2",
                       StringComparison.OrdinalIgnoreCase) &&
                   signer.IndexOf(
                       "CN=Cloudyne Systems (Scheibling Consulting AB)",
                       StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool HashMatches(string path, string expected)
        {
            if (!File.Exists(path)) return false;
            using (var algorithm = SHA256.Create())
            using (var stream = File.OpenRead(path))
            {
                var actual = BitConverter.ToString(algorithm.ComputeHash(stream)).Replace("-", string.Empty);
                return string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase);
            }
        }

        private static bool DriverSignatureMatches(string serviceName)
        {
            using (var machine = RegistryKey.OpenBaseKey(
                       RegistryHive.LocalMachine,
                       RegistryView.Registry64))
            using (var key = machine.OpenSubKey(
                       @"SYSTEM\CurrentControlSet\Services\" + serviceName))
            {
                var imagePath = key?.GetValue("ImagePath") as string;
                if (string.IsNullOrWhiteSpace(imagePath)) return false;
                imagePath = Environment.ExpandEnvironmentVariables(
                    imagePath.Trim());
                if (imagePath.StartsWith("\"", StringComparison.Ordinal))
                {
                    var closingQuote = imagePath.IndexOf('"', 1);
                    if (closingQuote <= 1) return false;
                    imagePath = imagePath.Substring(1, closingQuote - 1);
                }
                else
                {
                    var extension = imagePath.IndexOf(".sys",
                        StringComparison.OrdinalIgnoreCase);
                    if (extension >= 0)
                    {
                        imagePath = imagePath.Substring(0, extension + 4);
                    }
                }
                if (imagePath.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
                {
                    imagePath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                        imagePath.Substring(@"\SystemRoot\".Length));
                }
                else if (imagePath.StartsWith(@"\??\",
                             StringComparison.Ordinal) ||
                         imagePath.StartsWith(@"\\?\",
                             StringComparison.Ordinal))
                {
                    imagePath = imagePath.Substring(4);
                }
                else if (!Path.IsPathRooted(imagePath))
                {
                    imagePath = Path.Combine(
                        Environment.GetFolderPath(
                            Environment.SpecialFolder.Windows), imagePath);
                }
                string signer = ReadAuthenticodeSigner(Path.GetFullPath(imagePath));
                return signer.IndexOf(
                    "CN=Microsoft Windows Hardware Compatibility Publisher",
                    StringComparison.OrdinalIgnoreCase) >= 0;
            }
        }

        private static string ReadAuthenticodeSigner(string path)
        {
            string powershell = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.System),
                @"WindowsPowerShell\v1.0\powershell.exe");
            if (!File.Exists(powershell)) return string.Empty;

            const string command =
                "$s = Get-AuthenticodeSignature -LiteralPath $env:DS4W_SIGNED_FILE; " +
                "if ($s.Status -ne 'Valid' -or $null -eq $s.SignerCertificate) { exit 3 }; " +
                "[Console]::Out.Write($s.SignerCertificate.Subject)";
            var startInfo = new ProcessStartInfo(powershell)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            startInfo.ArgumentList.Add("-NoProfile");
            startInfo.ArgumentList.Add("-NonInteractive");
            startInfo.ArgumentList.Add("-ExecutionPolicy");
            startInfo.ArgumentList.Add("Bypass");
            startInfo.ArgumentList.Add("-Command");
            startInfo.ArgumentList.Add(command);
            startInfo.Environment["DS4W_SIGNED_FILE"] = path;

            using (var process = Process.Start(startInfo))
            {
                if (process == null) return string.Empty;
                Task<string> stdout = process.StandardOutput.ReadToEndAsync();
                Task<string> stderr = process.StandardError.ReadToEndAsync();
                if (!process.WaitForExit(10000))
                {
                    try { process.Kill(entireProcessTree: true); } catch { }
                    return string.Empty;
                }
                Task.WaitAll(stdout, stderr);
                return process.ExitCode == 0 ? stdout.Result.Trim() :
                    string.Empty;
            }
        }

        private static bool ViiperApiReady()
        {
            using (var client = new TcpClient())
            {
                client.NoDelay = true;
                client.SendTimeout = 1000;
                client.ReceiveTimeout = 1000;
                var connect = client.BeginConnect("127.0.0.1", 3242,
                    null, null);
                using (connect.AsyncWaitHandle)
                {
                    if (!connect.AsyncWaitHandle.WaitOne(1000)) return false;
                    client.EndConnect(connect);
                }

                using (var stream = client.GetStream())
                {
                    var request = Encoding.UTF8.GetBytes("ping\0");
                    stream.Write(request, 0, request.Length);
                    var response = new byte[512];
                    var total = 0;
                    var deadline = Stopwatch.StartNew();
                    while (total < response.Length &&
                           deadline.ElapsedMilliseconds < 1000)
                    {
                        stream.ReadTimeout = Math.Max(1,
                            1000 - (int)deadline.ElapsedMilliseconds);
                        var read = stream.Read(response, total,
                            response.Length - total);
                        if (read <= 0) break;
                        total += read;
                        if (Encoding.UTF8.GetString(response, 0, total)
                            .IndexOf("VIIPER",
                                StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            return true;
                        }
                    }
                    return false;
                }
            }
        }
    }
}
