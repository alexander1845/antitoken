using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Threading;

namespace TokenVault.App;

// Tells the player which server the game just joined, for a few seconds, in the corner of the screen the game is on.
// Nothing to answer: it never takes the focus, and clicks go through it to the game.
public partial class JoinNotice : Window
{
    private static JoinNotice? current;
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(6) };

    private JoinNotice(string address)
    {
        InitializeComponent();
        Joined.Text = "Joined " + address;
        SourceInitialized += (_, _) =>
        {
            IntPtr window = new WindowInteropHelper(this).Handle;
            const int appWindow = 0x40000, toolWindow = 0x80, noActivate = 0x8000000, clickThrough = 0x20 | 0x80000; // transparent + layered
            SetWindowLong(window, -20, (GetWindowLong(window, -20) & ~appWindow) | toolWindow | noActivate | clickThrough);
            SetLayeredWindowAttributes(window, 0, 255, 2 /* opaque */);
            App.RoundCorners(this);
        };
        Loaded += (_, _) => Place();
        timer.Tick += (_, _) => Close();
        Closed += (_, _) => { timer.Stop(); if (current == this) current = null; };
    }

    public static JoinNotice Show(string address)
    {
        current?.Close();
        current = new JoinNotice(address);
        current.Show();
        current.timer.Start();
        return current;
    }

    // Top right of the monitor with the active window. Physical pixels, because monitors can have different scaling.
    private void Place()
    {
        IntPtr window = new WindowInteropHelper(this).Handle;
        var monitor = new MonitorInfo { Size = Marshal.SizeOf<MonitorInfo>() };
        if (!GetMonitorInfo(MonitorFromWindow(GetForegroundWindow(), 1 /* primary if there is none */), ref monitor)) return;
        for (int i = 0; i < 2; i++) // the first move can change the scaling, and with it the size
        {
            GetWindowRect(window, out var size);
            SetWindowPos(window, IntPtr.Zero, monitor.Work.Right - (size.Right - size.Left) - 20, monitor.Work.Top + 20, 0, 0, 0x15 /* keep size, order and focus */);
        }
    }

    [StructLayout(LayoutKind.Sequential)] private struct Pixels { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] private struct MonitorInfo { public int Size; public Pixels Monitor, Work; public uint Flags; }

    [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll", EntryPoint = "GetWindowLongW")] private static extern int GetWindowLong(IntPtr window, int index);
    [DllImport("user32.dll", EntryPoint = "SetWindowLongW")] private static extern int SetWindowLong(IntPtr window, int index, int value);
    [DllImport("user32.dll")] private static extern bool SetLayeredWindowAttributes(IntPtr window, uint key, byte alpha, uint flags);
    [DllImport("user32.dll")] private static extern bool GetWindowRect(IntPtr window, out Pixels area);
    [DllImport("user32.dll")] private static extern bool SetWindowPos(IntPtr window, IntPtr after, int x, int y, int width, int height, uint flags);
    [DllImport("user32.dll")] private static extern IntPtr MonitorFromWindow(IntPtr window, uint fallback);
    [DllImport("user32.dll", EntryPoint = "GetMonitorInfoW")] private static extern bool GetMonitorInfo(IntPtr monitor, ref MonitorInfo info);
}
