// The one-click setup window.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Windows.Forms;

/// <summary>
/// One-click Connectite setup. Uses Python 3.11 or newer when Tk is present.
/// Otherwise downloads the official Python 3.15.3 installer and installs it
/// for the current user. Does not remove Python when Connectite is removed.
/// </summary>
internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        var quiet = false;
        foreach (var arg in args)
        {
            if (string.Equals(arg, "/quiet", StringComparison.OrdinalIgnoreCase))
                quiet = true;
        }
        var job = new SetupJob(quiet);
        if (quiet)
        {
            try
            {
                job.Run();
                return 0;
            }
            catch (Exception ex)
            {
                job.Log(ex.Message);
                return 1;
            }
        }
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.Run(new SetupForm(job));
        return job.ExitCode;
    }
}

internal sealed class SetupForm : Form
{
    private readonly SetupJob job;
    private readonly Label heading;
    private readonly Label status;
    private readonly ProgressBar progress;
    private readonly Button close;
    private bool busy = true;

    public SetupForm(SetupJob job)
    {
        this.job = job;
        Text = "Connectite Setup";
        Font = new Font("Segoe UI", 10f);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(460, 176);
        try
        {
            Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        }
        catch (Exception)
        {
        }
        heading = new Label
        {
            Text = "Connectite",
            Font = new Font("Segoe UI", 16f, FontStyle.Bold),
            ForeColor = Color.FromArgb(31, 111, 235),
            AutoSize = false,
            Bounds = new Rectangle(20, 16, 420, 32)
        };
        status = new Label
        {
            Text = "Preparing setup...",
            AutoSize = false,
            Bounds = new Rectangle(20, 56, 420, 52)
        };
        progress = new ProgressBar
        {
            Style = ProgressBarStyle.Marquee,
            MarqueeAnimationSpeed = 30,
            Bounds = new Rectangle(20, 116, 420, 18)
        };
        close = new Button
        {
            Text = "Close",
            Bounds = new Rectangle(344, 132, 96, 28),
            Visible = false
        };
        close.Click += (sender, args) => Close();
        Controls.Add(heading);
        Controls.Add(status);
        Controls.Add(progress);
        Controls.Add(close);
        AcceptButton = close;
        job.StatusChanged += text => BeginInvoke(new Action(() => status.Text = text));
        job.Finished += (ok, message) => BeginInvoke(new Action(() => ShowFinished(ok, message)));
    }

    protected override void OnShown(EventArgs e)
    {
        base.OnShown(e);
        var thread = new Thread(() =>
        {
            try
            {
                job.Run();
            }
            catch (Exception ex)
            {
                job.Log(ex.Message);
                job.ExitCode = 1;
                BeginInvoke(new Action(() => ShowFinished(false, ex.Message)));
            }
        });
        thread.IsBackground = true;
        thread.Start();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (busy)
            e.Cancel = true;
        base.OnFormClosing(e);
    }

    private void ShowFinished(bool ok, string message)
    {
        busy = false;
        progress.Visible = false;
        status.Text = message;
        close.Visible = true;
        close.Focus();
        if (!ok)
            MessageBox.Show(this, message, "Connectite Setup", MessageBoxButtons.OK, MessageBoxIcon.Error);
    }
}

internal sealed class SetupJob
{
    private const string PythonRelease = "3.15.3";
    private static readonly Version Minimum = new Version(3, 11);

    private static readonly Dictionary<string, string> Hashes = new Dictionary<string, string>
    {
        { "amd64", "fe13ff24929b14629d05df373260205465162c847e940ecd00afe7a30b182403" },
        { "arm64", "c548555f41f8d11653672c2e9be38a29bbb1d66cead70e80c4c8a38da5b8b5fc" },
        { "win32", "79a2dc0ebe9622d908ae311cab018e692e533066539385d80339534d6418a484" }
    };

    private readonly bool quiet;
    private readonly string logPath;

    public int ExitCode;
    public event Action<string> StatusChanged;
    public event Action<bool, string> Finished;

    public SetupJob(bool quiet)
    {
        this.quiet = quiet;
        logPath = Path.Combine(Path.GetTempPath(), "Connectite-Setup.log");
    }

    public void Run()
    {
        Status("Checking Python...");
        var found = FindPython();
        string python;
        if (found != null)
        {
            python = found.Exe;
            Status("Using Python " + found.Version + ".");
        }
        else
        {
            python = InstallPython();
            Status("Python " + PythonRelease + " is installed.");
        }
        Status("Installing Connectite...");
        var folder = ExtractPayload();
        try
        {
            var setup = Path.Combine(folder, "setup.py");
            if (!File.Exists(setup))
                throw new InvalidOperationException("The setup files were not packed into this program.");
            var result = Run(python, "\"" + setup + "\"", folder, 180000);
            if (result.Code != 0)
                throw new InvalidOperationException(string.IsNullOrWhiteSpace(result.Text)
                    ? "Connectite setup did not finish."
                    : result.Text.Trim());
            Log(result.Text.Trim());
        }
        finally
        {
            try
            {
                Directory.Delete(folder, true);
            }
            catch (Exception)
            {
            }
        }
        ExitCode = 0;
        const string done = "Connectite is installed. Shortcuts are on the desktop and in the Start menu.";
        Status(done);
        if (Finished != null)
            Finished(true, done);
    }

    public void Log(string message)
    {
        if (string.IsNullOrWhiteSpace(message))
            return;
        try
        {
            File.AppendAllText(logPath, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss ") + message.Trim() + Environment.NewLine, Encoding.UTF8);
        }
        catch (Exception)
        {
        }
    }

    private void Status(string message)
    {
        Log(message);
        if (StatusChanged != null)
            StatusChanged(message);
    }

    private string InstallPython()
    {
        var arch = MachineArch();
        string hash;
        if (!Hashes.TryGetValue(arch, out hash))
            throw new InvalidOperationException("This setup program does not have a Python installer for " + arch + ".");
        var fileName = arch == "win32" ? "python-" + PythonRelease + ".exe" : "python-" + PythonRelease + "-" + arch + ".exe";
        var url = "https://www.python.org/ftp/python/" + PythonRelease + "/" + fileName;
        var temp = Path.Combine(Path.GetTempPath(), "Connectite-Setup");
        Directory.CreateDirectory(temp);
        var installer = Path.Combine(temp, fileName);
        Status("Downloading Python " + PythonRelease + "...");
        try
        {
            ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072;
            var request = (HttpWebRequest)WebRequest.Create(url);
            request.UserAgent = "Connectite-Setup";
            request.Timeout = 60000;
            request.ReadWriteTimeout = 180000;
            using (var response = request.GetResponse())
            using (var input = response.GetResponseStream())
            using (var output = File.Create(installer))
            {
                input.CopyTo(output);
            }
            var actual = Sha256(installer);
            if (!actual.Equals(hash, StringComparison.OrdinalIgnoreCase))
            {
                File.Delete(installer);
                throw new InvalidOperationException("The Python download did not match the published checksum. Nothing was installed.");
            }
            var target = PythonTarget(arch);
            Status("Installing Python " + PythonRelease + "...");
            var anyPython = AnyPythonExists();
            var arguments = "/quiet InstallAllUsers=0 Include_launcher=0 Include_test=0 Include_doc=0 Include_tcltk=1 Include_pip=1 Shortcuts=0 CompileAll=0 AssociateFiles=0 "
                + (anyPython ? "PrependPath=0 " : "PrependPath=1 ")
                + "TargetDir=\"" + target + "\"";
            var result = Run(installer, arguments, temp, 600000);
            if (result.Code != 0)
                throw new InvalidOperationException("Python setup did not finish.");
            var python = Path.Combine(target, "python.exe");
            var chosen = Inspect(python);
            if (chosen == null)
                throw new InvalidOperationException("Python was installed, but Tk is missing.");
            return chosen.Exe;
        }
        catch (WebException)
        {
            throw new InvalidOperationException("Connectite could not download Python. Check the internet connection and try again.");
        }
        finally
        {
            try
            {
                if (File.Exists(installer))
                    File.Delete(installer);
            }
            catch (Exception)
            {
            }
        }
    }

    private static string PythonTarget(string arch)
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var name = arch == "win32" ? "Python315-32" : "Python315";
        return Path.Combine(local, "Programs", "Python", name);
    }

    private static string MachineArch()
    {
        ushort processMachine;
        ushort nativeMachine;
        if (IsWow64Process2(Process.GetCurrentProcess().Handle, out processMachine, out nativeMachine))
        {
            if (nativeMachine == 0xAA64)
                return "arm64";
            if (nativeMachine == 0x8664)
                return "amd64";
            if (nativeMachine == 0x014c)
                return "win32";
        }
        return "amd64";
    }

    private PythonInstall FindPython()
    {
        var paths = new List<string>();
        CollectFromPy(paths);
        CollectFromRegistry(paths);
        CollectFromDisk(paths);
        PythonInstall best = null;
        foreach (var path in paths)
        {
            var item = Inspect(path);
            if (item == null)
                continue;
            if (best == null || Prefer(item, best))
                best = item;
        }
        return best;
    }

    private static bool Prefer(PythonInstall item, PythonInstall best)
    {
        if (item.Final != best.Final)
            return item.Final;
        if (item.Native != best.Native)
            return item.Native;
        return item.Version > best.Version;
    }

    private bool AnyPythonExists()
    {
        var paths = new List<string>();
        CollectFromPy(paths);
        CollectFromRegistry(paths);
        CollectFromDisk(paths);
        return paths.Count > 0;
    }

    private void CollectFromPy(List<string> paths)
    {
        var py = FindOnPath("py.exe");
        if (py == null)
            return;
        var result = Run(py, "-0p", Environment.CurrentDirectory, 15000);
        if (result.Code != 0)
            return;
        foreach (var line in result.Text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var index = line.IndexOf(":\\", StringComparison.Ordinal);
            if (index <= 0)
                continue;
            AddCandidate(paths, line.Substring(index - 1).Trim());
        }
    }

    private static void CollectFromRegistry(List<string> paths)
    {
        foreach (var hive in new[] { Microsoft.Win32.Registry.CurrentUser, Microsoft.Win32.Registry.LocalMachine })
        {
            ReadPythonCore(paths, hive, @"Software\Python\PythonCore");
            ReadPythonCore(paths, hive, @"Software\WOW6432Node\Python\PythonCore");
        }
    }

    private static void ReadPythonCore(List<string> paths, Microsoft.Win32.RegistryKey hive, string subkey)
    {
        using (var core = hive.OpenSubKey(subkey))
        {
            if (core == null)
                return;
            foreach (var name in core.GetSubKeyNames())
            {
                using (var install = core.OpenSubKey(name + @"\InstallPath"))
                {
                    if (install == null)
                        continue;
                    var folder = install.GetValue(null) as string;
                    if (!string.IsNullOrWhiteSpace(folder))
                        AddCandidate(paths, Path.Combine(folder, "python.exe"));
                }
            }
        }
    }

    private static void CollectFromDisk(List<string> paths)
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        Scan(paths, Path.Combine(local, "Programs", "Python"), 2);
        Scan(paths, Path.Combine(local, "Python"), 3);
        Scan(paths, programFiles, 2);
        if (!string.IsNullOrEmpty(programFilesX86))
            Scan(paths, programFilesX86, 2);
    }

    private static void Scan(List<string> paths, string root, int depth)
    {
        if (string.IsNullOrEmpty(root) || !Directory.Exists(root) || depth < 0)
            return;
        try
        {
            AddCandidate(paths, Path.Combine(root, "python.exe"));
            if (depth == 0)
                return;
            foreach (var directory in Directory.GetDirectories(root))
                Scan(paths, directory, depth - 1);
        }
        catch (Exception)
        {
        }
    }

    private static void AddCandidate(List<string> paths, string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return;
        string full;
        try
        {
            full = Path.GetFullPath(path);
        }
        catch (Exception)
        {
            return;
        }
        if (full.IndexOf(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase) >= 0)
            return;
        if (!File.Exists(full))
            return;
        foreach (var existing in paths)
        {
            if (string.Equals(existing, full, StringComparison.OrdinalIgnoreCase))
                return;
        }
        paths.Add(full);
    }

    private PythonInstall Inspect(string python)
    {
        if (python.IndexOf(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase) >= 0 || !File.Exists(python))
            return null;
        var windowed = Path.Combine(Path.GetDirectoryName(python), "pythonw.exe");
        if (!File.Exists(windowed))
            return null;
        var probe = "import struct,sys\n"
            + "tk='yes'\n"
            + "try:\n import tkinter\n"
            + "except Exception:\n tk='no'\n"
            + "print(sys.version_info[0])\n"
            + "print(sys.version_info[1])\n"
            + "print(sys.version_info[2])\n"
            + "print(sys.version_info.releaselevel)\n"
            + "print(struct.calcsize('P')*8)\n"
            + "print(tk)\n";
        var script = Path.Combine(Path.GetTempPath(), "connectite-pycheck-" + Guid.NewGuid().ToString("N") + ".py");
        try
        {
            File.WriteAllText(script, probe.Replace("\n", Environment.NewLine), Encoding.ASCII);
            var result = Run(python, "\"" + script + "\"", Path.GetDirectoryName(python), 20000);
            if (result.Code != 0)
                return null;
            var lines = result.Text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            if (lines.Length < 6)
                return null;
            int major, minor, patch, bits;
            if (!int.TryParse(lines[0], out major) || !int.TryParse(lines[1], out minor) || !int.TryParse(lines[2], out patch) || !int.TryParse(lines[4], out bits))
                return null;
            var version = new Version(major, minor, patch);
            if (version < Minimum || lines[5].Trim() != "yes")
                return null;
            var nativeBits = MachineArch() == "win32" ? 32 : 64;
            return new PythonInstall
            {
                Exe = python,
                Version = version,
                Final = lines[3].Trim() == "final",
                Native = bits == nativeBits
            };
        }
        finally
        {
            try
            {
                File.Delete(script);
            }
            catch (Exception)
            {
            }
        }
    }

    private static string ExtractPayload()
    {
        var assembly = Assembly.GetExecutingAssembly();
        var stream = assembly.GetManifestResourceStream("Payload");
        if (stream == null)
            throw new InvalidOperationException("The setup program is missing its files.");
        var folder = Path.Combine(Path.GetTempPath(), "Connectite-Setup-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        var zipPath = Path.Combine(folder, "payload.zip");
        using (stream)
        using (var output = File.Create(zipPath))
        {
            stream.CopyTo(output);
        }
        ZipFile.ExtractToDirectory(zipPath, folder);
        File.Delete(zipPath);
        return folder;
    }

    private static string Sha256(string path)
    {
        using (var sha = SHA256.Create())
        using (var stream = File.OpenRead(path))
        {
            var hash = sha.ComputeHash(stream);
            var builder = new StringBuilder(hash.Length * 2);
            foreach (var value in hash)
                builder.Append(value.ToString("x2"));
            return builder.ToString();
        }
    }

    private static string FindOnPath(string name)
    {
        var path = Environment.GetEnvironmentVariable("PATH") ?? "";
        foreach (var folder in path.Split(';'))
        {
            if (string.IsNullOrWhiteSpace(folder))
                continue;
            try
            {
                var candidate = Path.Combine(folder.Trim(), name);
                if (File.Exists(candidate))
                    return candidate;
            }
            catch (Exception)
            {
            }
        }
        return null;
    }

    private CommandResult Run(string file, string arguments, string workingDirectory, int timeoutMs)
    {
        var info = new ProcessStartInfo
        {
            FileName = file,
            Arguments = arguments,
            WorkingDirectory = string.IsNullOrEmpty(workingDirectory) ? Environment.CurrentDirectory : workingDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        using (var process = new Process())
        {
            process.StartInfo = info;
            var output = new StringBuilder();
            process.OutputDataReceived += (sender, args) => { if (args.Data != null) output.AppendLine(args.Data); };
            process.ErrorDataReceived += (sender, args) => { if (args.Data != null) output.AppendLine(args.Data); };
            process.Start();
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            if (!process.WaitForExit(timeoutMs))
            {
                try
                {
                    process.Kill();
                }
                catch (Exception)
                {
                }
                throw new InvalidOperationException("A setup step took too long.");
            }
            process.WaitForExit();
            return new CommandResult { Code = process.ExitCode, Text = output.ToString() };
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsWow64Process2(IntPtr process, out ushort processMachine, out ushort nativeMachine);

    private sealed class PythonInstall
    {
        public string Exe;
        public Version Version;
        public bool Final;
        public bool Native;
    }

    private struct CommandResult
    {
        public int Code;
        public string Text;
    }
}

