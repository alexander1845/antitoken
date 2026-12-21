using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Threading;
using TokenVault.Vault;

namespace TokenVault.App;

// Asks the player whether to join a server. This window belongs to Token Vault (normal integrity); Windows' UIPI stops the
// sandboxed (low integrity) game from clicking it or sending it keys. Block is the safe default: Escape, closing the
// window, or running out of time all block. JoinGuard keeps a click meant for the game from landing on Join.
// It shows the address Token Vault will really connect to, in full, and never a name the game supplied.
public partial class JoinPrompt : Window
{
    private readonly TaskCompletionSource<JoinAnswer> result = new();
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromMilliseconds(50) };
    private readonly JoinGuard guard = new();
    private readonly TimeSpan limit;
    private readonly long began = Environment.TickCount64;
    private readonly IntPtr before = GetForegroundWindow(); // the game, normally
    private readonly bool beforeIsGame;
    private bool wasReady;

    private JoinPrompt(JoinRequest request, string player, ImageSource? icon, Func<int, bool>? isGame)
    {
        InitializeComponent();
        limit = request.TimeLimit;
        _ = GetWindowThreadProcessId(before, out uint pid);
        beforeIsGame = isGame?.Invoke((int)pid) == true;
        // Comes to the front only over the game or Token Vault itself, never over something else the player is doing.
        ShowActivated = beforeIsGame || pid == (uint)Environment.ProcessId || isGame is null;

        var server = request.Server;
        Question.Text = $"Join this server as {player}?";
        Address.Text = server.Address;
        ServerTile.Background = Tiles.For(server.Host);
        ServerInitial.Text = Tiles.Initial(server.Host);
        ServerIcon.Source = request.IsNew ? null : icon;
        Detail.Text = request.IsNew ? "You haven't joined it before. Only join if you just picked it in Minecraft and trust it."
            : "Only join if you just picked it in Minecraft.";
        if (request.Place != ServerPlace.Internet)
        {
            PlaceNote.Visibility = Visibility.Visible;
            PlaceText.Text = request.Place == ServerPlace.ThisPc ? "This address leads to your own PC. Block it unless you run a server here."
                : "This address leads to a device on your home network. Block it unless someone at home runs a server.";
        }

        SourceInitialized += (_, _) => { App.MatchTitleBar(this); App.RoundCorners(this); };
        Loaded += (_, _) => { Place(); guard.Shown(PointerOnJoin()); };
        Activated += (_, _) => { guard.Activated(); Tick(); };
        Deactivated += (_, _) => { guard.Deactivated(); Tick(); };
        PreviewMouseDown += (_, _) => guard.Input();
        PreviewKeyDown += (_, _) => guard.Input();
        timer.Tick += (_, _) => Tick();
        Closed += (_, _) => { timer.Stop(); result.TrySetResult(JoinAnswer.Block); };
    }

    // icon: the saved server's own picture, if known. isGame: whether a process ID belongs to the running game.
    public static async Task<JoinAnswer> AskAsync(JoinRequest request, string player, ImageSource? icon, Func<int, bool>? isGame, CancellationToken ct)
    {
        if (ct.IsCancellationRequested) return JoinAnswer.Block;
        var prompt = new JoinPrompt(request, player, icon, isGame);
        prompt.Tick();
        prompt.timer.Start();
        prompt.Show();
        if (prompt.ShowActivated) prompt.ComeToFront();
        using (ct.Register(() => prompt.Dispatcher.BeginInvoke(() => prompt.Finish(JoinAnswer.Block))))
            return await prompt.result.Task;
    }

    private void Tick()
    {
        double left = 1 - (Environment.TickCount64 - began) / limit.TotalMilliseconds;
        if (left <= 0) { Finish(JoinAnswer.Block); return; }
        TimeScale.ScaleX = left;
        int seconds = (int)Math.Ceiling(left * limit.TotalSeconds);
        Hint.Text = !IsActive ? "Click here to answer" : seconds <= 10 ? $"Blocks in {seconds} s" : "";
        if (!PointerOnJoin()) guard.PointerLeftJoin();
        JoinButton.IsEnabled = guard.Ready;
        // Only now, so that Space or Enter meant for the game doesn't press Block either.
        if (guard.Ready && !wasReady) BlockButton.Focus();
        wasReady = guard.Ready;
    }

    private void Finish(JoinAnswer answer)
    {
        if (!result.TrySetResult(answer)) return;
        bool returnToGame = beforeIsGame && IsActive;
        if (IsLoaded) Close();
        if (!returnToGame) return;
        if (IsIconic(before)) ShowWindow(before, 9 /* SW_RESTORE */); // a fullscreen game minimises itself when it loses focus
        SetForegroundWindow(before);
    }

    private void Join_Click(object sender, RoutedEventArgs e)
    {
        if (guard.Ready && IsActive) Finish(DontAsk.IsChecked == true ? JoinAnswer.JoinWithoutAsking : JoinAnswer.Join);
    }
    private void Block_Click(object sender, RoutedEventArgs e) => Finish(JoinAnswer.Block);

    // ----- Position and focus. Physical pixels, because monitors can have different scaling. -----

    // Top middle of the monitor the game is on, always the same spot; lower only if Join would be under the pointer.
    private void Place()
    {
        IntPtr window = new WindowInteropHelper(this).Handle;
        var monitor = new MonitorInfo { Size = Marshal.SizeOf<MonitorInfo>() };
        if (!GetMonitorInfo(MonitorFromWindow(before, 1 /* primary if there is none */), ref monitor)) return;
        var area = monitor.Work;
        int top = area.Top + (area.Bottom - area.Top) / 14;
        void Move()
        {
            GetWindowRect(window, out var size);
            SetWindowPos(window, IntPtr.Zero, (area.Left + area.Right - (size.Right - size.Left)) / 2, top, 0, 0, 0x15 /* keep size, order and focus */);
        }
        Move();
        Move(); // the first move can change the scaling, and with it the size
        if (!PointerOnJoin() || !GetCursorPos(out var pointer)) return;
        top = pointer.Y + 24;
        Move();
    }

    private bool PointerOnJoin()
    {
        if (!JoinButton.IsLoaded || PresentationSource.FromVisual(JoinButton) is null || !GetCursorPos(out var pointer)) return false;
        var area = new Rect(JoinButton.PointToScreen(new()), JoinButton.PointToScreen(new(JoinButton.ActualWidth, JoinButton.ActualHeight)));
        return area.Contains(pointer.X, pointer.Y);
    }

    // Windows only lets a program take the foreground if it had the last input, and a fullscreen game covers a window that
    // isn't in front: the player would never see the question. An empty mouse event of our own satisfies the rule.
    private void ComeToFront()
    {
        IntPtr window = new WindowInteropHelper(this).Handle;
        if (!Activate() || GetForegroundWindow() != window)
        {
            var nothing = new Input();
            _ = SendInput(1, ref nothing, Marshal.SizeOf<Input>());
            SetForegroundWindow(window);
        }
    }

    [StructLayout(LayoutKind.Sequential)] private struct Pixels { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] private struct Pixel { public int X, Y; }
    [StructLayout(LayoutKind.Sequential)] private struct MonitorInfo { public int Size; public Pixels Monitor, Work; public uint Flags; }
    // A mouse event (type 0) that moves nothing and presses nothing.
    [StructLayout(LayoutKind.Sequential)] private struct Input { public uint Type; public MouseInput Mouse; }
    [StructLayout(LayoutKind.Sequential)] private struct MouseInput { public int X, Y; public uint Data, Flags, Time; public IntPtr Extra; }

    [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr window);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
    [DllImport("user32.dll")] private static extern bool IsIconic(IntPtr window);
    [DllImport("user32.dll")] private static extern bool ShowWindow(IntPtr window, int command);
    [DllImport("user32.dll")] private static extern bool GetWindowRect(IntPtr window, out Pixels area);
    [DllImport("user32.dll")] private static extern bool SetWindowPos(IntPtr window, IntPtr after, int x, int y, int width, int height, uint flags);
    [DllImport("user32.dll")] private static extern IntPtr MonitorFromWindow(IntPtr window, uint fallback);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "GetMonitorInfoW")] private static extern bool GetMonitorInfo(IntPtr monitor, ref MonitorInfo info);
    [DllImport("user32.dll")] private static extern bool GetCursorPos(out Pixel point);
    [DllImport("user32.dll", SetLastError = true)] private static extern uint SendInput(uint count, ref Input input, int size);
}
