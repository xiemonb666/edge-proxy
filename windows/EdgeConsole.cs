// Windows console launcher. Build with the .NET Framework C# 5 compiler.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

internal static class EdgeConsole
{
    private sealed class Tool
    {
        internal readonly string FileName, Title, ShortTitle, Hint, Group;
        internal Tool(string file, string title, string shortTitle, string hint, string group = "")
        {
            FileName = file;
            Title = title;
            ShortTitle = shortTitle;
            Hint = hint;
            Group = group;
        }
    }

    // This fixed list is the only source of command text. Keep shortcuts stable.
    private static readonly Tool[] Tools = {
        new Tool("打开管理面板.cmd", "打开管理面板", "管理面板", "查看服务器状态、流量用量与维护选项", "设备与订阅"),
        new Tool("手机扫码导入.cmd", "手机扫码导入", "扫码导入", "为手机或平板显示订阅二维码"),
        new Tool("查看订阅链接.cmd", "查看订阅链接", "订阅链接", "确认后显示私人链接，请勿分享"),
        new Tool("检查ChatGPT证书.cmd", "检查 ChatGPT 证书", "证书检查", "通过本机代理验证站点证书", "本机工具"),
        new Tool("可选智能分流.cmd", "可选智能分流", "智能分流", "为指定的公开资源按需比速"),
        new Tool("下载公开模型.cmd", "下载公开模型", "公开模型", "下载 Hugging Face 模型文件", "公开下载"),
        new Tool("下载公开数据集.cmd", "下载公开数据集", "公开数据集", "下载 Hugging Face 数据文件"),
        new Tool("连接服务器.cmd", "连接服务器", "连接服务器", "打开 SSH 终端，输入 exit 断开", "高级")
    };
    private const int PrivateLink = 2;

    // All menu strings consist solely of ASCII and double-width Chinese text.
    private static int Cells(string value)
    {
        int n = 0;
        foreach (char c in value) n += c < 128 ? 1 : 2;
        return n;
    }

    private static string Fit(string value, int cells)
    {
        int i = 0;
        while (i < value.Length && (cells -= value[i] < 128 ? 1 : 2) >= 0) i++;
        return value.Substring(0, i);
    }

    private static bool MenuFits(int width, int height)
    {
        return width >= 20 && height >= 3;
    }

    private static string[] Frame(int width, int height, int selected, bool confirm)
    {
        if (width < 2 || height < 1) return new string[0];
        int columns = width - 1; // Leave the terminal's wrap column unused.
        if (!MenuFits(width, height))
            return new[] { columns >= 17 ? "请放大窗口 Q 退出" : columns >= 13 ? "请放大 Q 退出" :
                           columns >= 10 ? "放大窗口 Q" : columns >= 5 ? "Q退出" : "Q" };
        bool spacious = columns >= 62;
        bool groups = height >= 19;
        var rows = new List<string>();
        // Even a three-line window must show the selected tool, warning and action.
        if (height > 3 || !confirm)
            rows.Add(columns >= 28 ? "  Edge Proxy  /  本地控制台" : "  Edge Proxy");
        if (height >= 21 && columns >= 36) rows.Add("  菜单离线可用，部分工具需要联网。");
        int visible = Math.Min(Tools.Length, Math.Max(1, height - 3));
        int first = Math.Min(Tools.Length - visible, Math.Max(0, selected - visible / 2));
        for (int i = first; i < first + visible; i++)
        {
            Tool item = Tools[i];
            if (groups && item.Group != "")
            {
                rows.Add("");
                rows.Add("  " + item.Group);
            }
            string label = columns >= 24 ? item.Title : item.ShortTitle;
            string text = (i == selected ? "> " : "  ") + (i + 1) + "  " + label;
            if (spacious) text += new string(' ', 27 - Cells(text)) + item.Hint;
            rows.Add(text);
        }
        if (rows.Count + 3 <= height) rows.Add("");
        if (confirm)
        {
            rows.Add(columns >= 40 ? "  将显示私人订阅链接，请先停止屏幕共享。" : "  请先停止屏幕共享");
            rows.Add(columns >= 28 ? "  Enter 显示    Esc 返回" : "Enter 显示 Esc 返回");
        }
        else
        {
            if (!spacious && columns >= 36 && rows.Count + 2 <= height) rows.Add("  " + Tools[selected].Hint);
            rows.Add(columns >= 54 ? "  上下键选择    Enter 打开    1-8 直达    Esc / Q 退出"
                     : columns >= 31 ? "  上下选择  Enter 打开  Q 退出" : "Enter 打开 Q 退出");
        }
        for (int i = 0; i < rows.Count; i++) rows[i] = Fit(rows[i], columns);
        return rows.ToArray();
    }

    private enum Action { Stay, Open, Quit, Wait }

    private static Action Navigate(ConsoleKeyInfo input, ref int selected, ref bool confirm, bool enabled = true)
    {
        ConsoleKey key = input.Key;
        if (key == ConsoleKey.Q || input.KeyChar == '0' || input.KeyChar == '\x03') return Action.Quit;
        if (!enabled)
        {
            confirm = false;
            return key == ConsoleKey.Escape ? Action.Quit : Action.Stay;
        }
        if (confirm)
        {
            if (key == ConsoleKey.Escape) confirm = false;
            if (key != ConsoleKey.Enter) return Action.Stay;
            confirm = false;
            return Action.Open;
        }
        if (key == ConsoleKey.Escape) return Action.Quit;
        if (key == ConsoleKey.UpArrow) selected = (selected + Tools.Length - 1) % Tools.Length;
        else if (key == ConsoleKey.DownArrow) selected = (selected + 1) % Tools.Length;
        else if (key == ConsoleKey.Home) selected = 0;
        else if (key == ConsoleKey.End) selected = Tools.Length - 1;
        else if (key == ConsoleKey.Enter || (input.KeyChar >= '1' && input.KeyChar <= '8'))
        {
            if (key != ConsoleKey.Enter) selected = input.KeyChar - '1';
            confirm = selected == PrivateLink;
            if (!confirm) return Action.Open;
        }
        return Action.Stay;
    }

    private static Action AfterTool(ConsoleKeyInfo input)
    {
        if (input.Key == ConsoleKey.Enter || input.Key == ConsoleKey.Escape) return Action.Stay;
        if (input.Key == ConsoleKey.Q || input.KeyChar == '0' || input.KeyChar == '\x03') return Action.Quit;
        return Action.Wait;
    }

    private static ProcessStartInfo Command(int index, string folder)
    {
        // cmd may substitute a different working directory for a UNC path.
        if (folder.StartsWith(@"\\", StringComparison.Ordinal))
            throw new ArgumentException("Local folder required");
        // Never interpolate a path, command-line argument or environment value into /c.
        // The working directory goes directly to CreateProcess, not through cmd's parser.
        var info = new ProcessStartInfo {
            FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            WorkingDirectory = folder,
            UseShellExecute = false,
            CreateNoWindow = false,
            Arguments = "/d /q /e:on /v:off /s /c \"\".\\" + Tools[index].FileName + "\"\""
        };
        info.EnvironmentVariables["EDGE_CONSOLE"] = "1";
        return info;
    }

    [DllImport("kernel32.dll")] private static extern IntPtr GetStdHandle(int handle);
    [DllImport("kernel32.dll")] private static extern bool GetConsoleMode(IntPtr handle, out uint mode);
    [DllImport("kernel32.dll")] private static extern bool SetConsoleMode(IntPtr handle, uint mode);
    [DllImport("kernel32.dll")] private static extern uint GetConsoleCP();
    [DllImport("kernel32.dll")] private static extern uint GetConsoleOutputCP();
    [DllImport("kernel32.dll")] private static extern bool SetConsoleCP(uint cp);
    [DllImport("kernel32.dll")] private static extern bool SetConsoleOutputCP(uint cp);

    // Return a single user-facing error after the child's console modes are restored.
    private static string Run(int selected)
    {
        string folder = AppDomain.CurrentDomain.BaseDirectory;
        if (folder.StartsWith(@"\\", StringComparison.Ordinal))
            return "请将完整工具包放到本机目录后再打开。";
        if (!File.Exists(Path.Combine(folder, Tools[selected].FileName)))
            return "未找到同目录的 " + Tools[selected].FileName + "，请恢复完整工具包。";
        IntPtr input = GetStdHandle(-10), output = GetStdHandle(-11);
        uint inMode, outMode, cp = GetConsoleCP(), outCP = GetConsoleOutputCP();
        bool gotIn = GetConsoleMode(input, out inMode), gotOut = GetConsoleMode(output, out outMode);
        try
        {
            using (Process process = Process.Start(Command(selected, folder)))
            {
                process.WaitForExit();
                return process.ExitCode == 0 ? null :
                    "工具未完成（退出代码 " + process.ExitCode + "），请查看上方提示。";
            }
        }
        catch (Win32Exception)
        {
            return "无法启动工具，请检查工具包的路径和运行权限。";
        }
        catch (InvalidOperationException)
        {
            return "无法取得工具的运行结果。请检查工具窗口是否仍在运行。";
        }
        finally
        {
            // SSH clients and interrupted batch files may leave input or display modes changed.
            if (gotIn) SetConsoleMode(input, inMode);
            if (gotOut) SetConsoleMode(output, outMode);
            if (cp != 0 && cp != GetConsoleCP()) SetConsoleCP(cp);
            if (outCP != 0 && outCP != GetConsoleOutputCP()) SetConsoleOutputCP(outCP);
        }
    }

    private static string RowUpdate(string line, string old, int columns, bool repaint)
    {
        if (!repaint)
        {
            if (line == old) return "";
            // Selection moves only change the arrow and the highlighted number.
            if (line.Length >= 3 && old.Length == line.Length && (line[0] == '>' || old[0] == '>') &&
                string.CompareOrdinal(line, 1, old, 1, line.Length - 1) == 0)
                return line.Substring(0, 3);
        }
        int occupied = repaint ? columns : Math.Min(columns, Cells(old));
        return line + new string(' ', Math.Max(0, occupied - Cells(line)));
    }

    private static void Paint(string[] frame, string[] previous, int width, int height,
                              ConsoleColor normal, bool color, bool repaint)
    {
        if (width < 2 || height < 1) return;
        int oldRows = previous.Length;
        if (repaint)
            foreach (string row in previous) oldRows += Cells(row) / width; // Wrapped during resize.
        int rows = Math.Min(Math.Max(frame.Length, oldRows), height);
        for (int i = 0; i < rows; i++)
        {
            string line = i < frame.Length ? frame[i] : "";
            string old = i < previous.Length ? previous[i] : "";
            string update = RowUpdate(line, old, width - 1, repaint);
            if (update.Length == 0) continue;
            Console.SetCursorPosition(0, i);
            if (color && line.StartsWith("> ", StringComparison.Ordinal))
            {
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.Write(update.Substring(0, 3));
                Console.ForegroundColor = normal;
                if (update.Length > 3) Console.Write(update.Substring(3));
            }
            else
            {
                if (color) Console.ForegroundColor = i == 0 ? ConsoleColor.Cyan : normal;
                Console.Write(update);
            }
        }
        if (color) Console.ForegroundColor = normal;
    }

    private static bool ShowTool(int selected, ConsoleColor normal, ConsoleColor background)
    {
        Console.Clear();
        Console.CursorVisible = true;
        string error;
        try
        {
            Console.TreatControlCAsInput = false;
            error = Run(selected);
        }
        finally
        {
            Console.TreatControlCAsInput = true;
            Console.ForegroundColor = normal;
            Console.BackgroundColor = background;
            Console.CursorVisible = true;
        }
        Console.WriteLine();
        if (error != null) Console.WriteLine(error);
        else if (selected == PrivateLink) Console.WriteLine("订阅链接仅供本人使用，请勿分享或截图。");
        Console.WriteLine("Enter / Esc 返回菜单    Q 退出");
        Action next;
        do { next = AfterTool(Console.ReadKey(true)); } while (next == Action.Wait);
        Console.Clear();
        Console.CursorVisible = false;
        return next != Action.Quit;
    }

    private static int Interactive()
    {
        int selected = 0;
        bool confirm = false;
        bool cursor = Console.CursorVisible, ctrl = Console.TreatControlCAsInput;
        ConsoleColor normal = Console.ForegroundColor, background = Console.BackgroundColor;
        bool color = Environment.GetEnvironmentVariable("NO_COLOR") == null &&
                     background != ConsoleColor.Cyan && background != ConsoleColor.Yellow;
        // Keep the parent alive when Ctrl+C is intended for a foreground tool.
        ConsoleCancelEventHandler cancel = delegate(object sender, ConsoleCancelEventArgs e) { e.Cancel = true; };
        Console.CancelKeyPress += cancel;
        try
        {
            Console.TreatControlCAsInput = true;
            Console.CursorVisible = false;
            Console.Clear();
            string[] previous = new string[0];
            int lastWidth = 0, lastHeight = 0;
            for (;;)
            {
                int w = Console.WindowWidth, h = Console.WindowHeight;
                bool enabled = MenuFits(w, h);
                if (!enabled) confirm = false;
                string[] frame = Frame(w, h, selected, confirm);
                bool repaint = lastWidth != 0 && (w != lastWidth || h != lastHeight);
                try { Paint(frame, previous, w, h, normal, color, repaint); }
                catch (ArgumentOutOfRangeException)
                {
                    // Window changed mid-paint. Keep the old extent so stale text gets erased.
                    lastWidth = -1;
                    if (frame.Length > previous.Length) previous = frame;
                    continue;
                }
                lastWidth = w;
                lastHeight = h;
                previous = frame;
                while (!Console.KeyAvailable && w == Console.WindowWidth && h == Console.WindowHeight)
                    Thread.Sleep(40);
                if (!Console.KeyAvailable) continue;
                Action step = Navigate(Console.ReadKey(true), ref selected, ref confirm,
                                       enabled && w == Console.WindowWidth && h == Console.WindowHeight);
                if (step == Action.Quit) { Console.Clear(); return 0; }
                if (step != Action.Open) continue;
                if (!ShowTool(selected, normal, background)) return 0;
                previous = new string[0];
            }
        }
        finally
        {
            Console.CancelKeyPress -= cancel;
            Console.TreatControlCAsInput = ctrl;
            Console.ForegroundColor = normal;
            Console.BackgroundColor = background;
            Console.CursorVisible = cursor;
        }
    }

    private static void Require(bool ok)
    {
        if (!ok) throw new InvalidOperationException("Self-test failed");
    }

    private static ConsoleKeyInfo Key(ConsoleKey key, char ch = '\0')
    {
        return new ConsoleKeyInfo(ch, key, false, false, false);
    }

    private static void SelfTest()
    {
        // No filesystem inspection, network, shell invocation or console interaction.
        const string folder = @"C:\中文 空格 & !^ (测试) %PATH%";
        int selected = 0;
        bool confirm = false;
        Require(Tools.Length == 8);
        for (int i = 0; i < Tools.Length; i++)
        {
            string name = Tools[i].FileName;
            Require(name.EndsWith(".cmd", StringComparison.Ordinal) && name == Path.GetFileName(name));
            Require(name.IndexOfAny("\"%&|<>^!()\r\n".ToCharArray()) < 0);
            for (int j = 0; j < i; j++) Require(name != Tools[j].FileName);
            ProcessStartInfo info = Command(i, folder);
            Require(info.WorkingDirectory == folder && !info.UseShellExecute && !info.CreateNoWindow);
            Require(info.FileName == Path.Combine(Environment.SystemDirectory, "cmd.exe"));
            Require(info.Arguments == "/d /q /e:on /v:off /s /c \"\".\\" + name + "\"\"");
            Require(info.EnvironmentVariables["EDGE_CONSOLE"] == "1");
            Action action = Navigate(Key(ConsoleKey.D1 + i, (char)('1' + i)), ref selected, ref confirm);
            Require(selected == i);
            if (i == PrivateLink)
            {
                Require(action == Action.Stay && confirm);
                Require(Navigate(Key(ConsoleKey.Escape), ref selected, ref confirm) == Action.Stay && !confirm);
                Require(Navigate(Key(ConsoleKey.Enter), ref selected, ref confirm) == Action.Stay && confirm);
                action = Navigate(Key(ConsoleKey.Enter), ref selected, ref confirm);
            }
            Require(action == Action.Open && !confirm);
            foreach (int width in new[] { 20, 24, 25, 29, 32, 37, 41, 55, 63, 80, 120 })
            for (int height = 3; height <= 25; height++)
            {
                string[] frame = Frame(width, height, i, i == PrivateLink);
                int markers = 0;
                foreach (string line in frame)
                {
                    if (line.StartsWith("> " + (i + 1), StringComparison.Ordinal)) markers++;
                    Require(Cells(line) < width);
                }
                Require(markers == 1 && frame.Length <= height);
                if (i == PrivateLink)
                {
                    Require(frame[frame.Length - 2].Contains("停止屏幕共享"));
                    Require(frame[frame.Length - 1].Contains("Enter 显示") &&
                            frame[frame.Length - 1].Contains("Esc 返回"));
                }
            }
        }
        Require(Navigate(Key(ConsoleKey.DownArrow), ref selected, ref confirm) == Action.Stay && selected == 0);
        Require(Navigate(Key(ConsoleKey.UpArrow), ref selected, ref confirm) == Action.Stay && selected == 7);
        Require(Navigate(Key(ConsoleKey.Escape), ref selected, ref confirm) == Action.Quit);
        Require(AfterTool(Key(ConsoleKey.Enter)) == Action.Stay);
        Require(AfterTool(Key(ConsoleKey.Escape)) == Action.Stay);
        Require(AfterTool(Key(ConsoleKey.Q)) == Action.Quit);
        Require(AfterTool(Key(ConsoleKey.Spacebar)) == Action.Wait);

        // Tiny windows still accept quit, never a blind launch or private confirmation.
        for (int width = 1; width <= 20; width++)
        for (int height = 1; height <= 3; height++)
        {
            if (MenuFits(width, height)) continue;
            string[] small = Frame(width, height, PrivateLink, true);
            Require(width == 1 ? small.Length == 0 :
                small.Length == 1 && Cells(small[0]) < width && small[0].Contains("Q"));
        }
        selected = PrivateLink;
        confirm = true;
        Require(Navigate(Key(ConsoleKey.Enter), ref selected, ref confirm, false) == Action.Stay && !confirm);
        Require(Navigate(Key(ConsoleKey.D1, '1'), ref selected, ref confirm, false) == Action.Stay &&
                selected == PrivateLink);
        Require(Navigate(Key(ConsoleKey.Q), ref selected, ref confirm, false) == Action.Quit);
        Require(Navigate(Key(ConsoleKey.Escape), ref selected, ref confirm, false) == Action.Quit);

        // A normal move updates just two prefixes, including wraparound from 8 to 1.
        for (int i = 0; i < Tools.Length; i++)
        {
            string[] before = Frame(80, 25, i, false);
            string[] after = Frame(80, 25, (i + 1) % Tools.Length, false);
            int writes = 0;
            for (int row = 0; row < after.Length; row++)
            {
                string update = RowUpdate(after[row], before[row], 79, false);
                if (update.Length == 0) continue;
                Require(update.Length == 3 && update + before[row].Substring(3) == after[row]);
                writes++;
            }
            Require(writes == 2);
        }
        Require(RowUpdate("短", "原文字", 19, false) == "短    ");
        Require(RowUpdate("", "旧行", 19, false) == "    ");
        Require(Cells(RowUpdate("重绘", "重绘", 19, true)) == 19);
    }

    private static int Main(string[] args)
    {
        try
        {
            if (Console.IsOutputRedirected)
                Console.SetOut(new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false)) { AutoFlush = true });
            else
                Console.OutputEncoding = Encoding.Unicode;
            if (args.Length == 1 && args[0] == "--self-test")
            {
                SelfTest();
                Console.WriteLine("PASS 8 tools / offline");
                return 0;
            }
            if (args.Length == 0 && !Console.IsInputRedirected && !Console.IsOutputRedirected)
                return Interactive();
            int width = 80;
            if (args.Length > 2 || (args.Length > 0 && args[0] != "--preview") ||
                (args.Length == 2 && (!int.TryParse(args[1], NumberStyles.None, CultureInfo.InvariantCulture,
                                                      out width) || width < 20 || width > 240)))
            {
                Console.WriteLine("用法  EdgeConsole.exe [--preview [20-240] | --self-test]");
                return 2;
            }
            foreach (string line in Frame(width, 25, 0, false)) Console.WriteLine(line);
            return 0;
        }
        catch (Exception)
        {
            Console.WriteLine("控制台未能完成操作。请使用 Windows 终端或双击对应的 CMD。");
            return 1;
        }
    }
}
