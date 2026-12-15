using System;
using System.Diagnostics;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace Fenxiang.App.UI;

/// <summary>
/// A modern dark Windows 10/11-style toast card. It never takes focus and never
/// appears in the Taskbar or Alt-Tab, and it closes itself (or on click) so the
/// hosting process can exit cleanly.
/// </summary>
internal sealed class ToastPopupForm : Form
{
    private const int ToastWidth = 340;
    private const int ToastHeight = 86;
    private const int EdgeMargin = 16;

    private readonly string? _openDirectory;
    private readonly System.Windows.Forms.Timer _autoCloseTimer = new() { Interval = 4500 };

    public ToastPopupForm(string title, string body, string? openDirectory = null)
    {
        _openDirectory = openDirectory;

        SuspendLayout();

        Width = ToastWidth;
        Height = ToastHeight;
        FormBorderStyle = FormBorderStyle.None;
        ShowInTaskbar = false;
        TopMost = true;
        StartPosition = FormStartPosition.Manual;
        BackColor = Color.FromArgb(0x24, 0x24, 0x24);
        DoubleBuffered = true;
        Cursor = Cursors.Hand;

        Rectangle workingArea = Screen.PrimaryScreen?.WorkingArea
            ?? new Rectangle(0, 0, 1280, 720);
        Location = new Point(
            workingArea.Right - ToastWidth - EdgeMargin,
            workingArea.Bottom - ToastHeight - EdgeMargin);

        var iconBox = new PictureBox
        {
            Size = new Size(32, 32),
            Location = new Point(16, (ToastHeight - 32) / 2),
            SizeMode = PictureBoxSizeMode.Zoom,
            BackColor = Color.Transparent,
            Image = LoadAppIcon(),
            Cursor = Cursors.Hand
        };
        iconBox.Click += OnCardClick;
        Controls.Add(iconBox);

        var titleLabel = new Label
        {
            Text = title,
            AutoSize = false,
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 10.5f, FontStyle.Bold, GraphicsUnit.Point),
            Location = new Point(60, 18),
            Size = new Size(ToastWidth - 60 - 34, 22),
            BackColor = Color.Transparent,
            TextAlign = ContentAlignment.MiddleLeft,
            AutoEllipsis = true,
            Cursor = Cursors.Hand
        };
        titleLabel.Click += OnCardClick;
        Controls.Add(titleLabel);

        var bodyLabel = new Label
        {
            Text = body,
            AutoSize = false,
            ForeColor = Color.FromArgb(0xC8, 0xC8, 0xC8),
            Font = new Font("Segoe UI", 9f, FontStyle.Regular, GraphicsUnit.Point),
            Location = new Point(60, 42),
            Size = new Size(ToastWidth - 60 - 34, 26),
            BackColor = Color.Transparent,
            TextAlign = ContentAlignment.TopLeft,
            AutoEllipsis = true,
            Cursor = Cursors.Hand
        };
        bodyLabel.Click += OnCardClick;
        Controls.Add(bodyLabel);

        var closeButton = new Label
        {
            Text = "×",
            AutoSize = false,
            ForeColor = Color.FromArgb(0x9A, 0x9A, 0x9A),
            Font = new Font("Segoe UI", 10.5f, FontStyle.Regular, GraphicsUnit.Point),
            Location = new Point(ToastWidth - 30, 6),
            Size = new Size(22, 22),
            TextAlign = ContentAlignment.MiddleCenter,
            BackColor = Color.Transparent,
            Cursor = Cursors.Hand
        };
        closeButton.Click += (_, _) => Close();
        closeButton.MouseEnter += (_, _) => closeButton.ForeColor = Color.White;
        closeButton.MouseLeave += (_, _) => closeButton.ForeColor = Color.FromArgb(0x9A, 0x9A, 0x9A);
        Controls.Add(closeButton);

        Click += OnCardClick;
        _autoCloseTimer.Tick += OnAutoCloseTick;

        ResumeLayout(false);
    }

    protected override bool ShowWithoutActivation => true;

    protected override CreateParams CreateParams
    {
        get
        {
            CreateParams createParams = base.CreateParams;
            createParams.ExStyle |= 0x08000000 | 0x00000080; // WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW
            return createParams;
        }
    }

    protected override void OnShown(EventArgs e)
    {
        base.OnShown(e);
        SetWindowPos(
            Handle,
            new IntPtr(-1), // HWND_TOPMOST
            0, 0, 0, 0,
            0x0002 | 0x0001 | 0x0010 | 0x0040); // SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW
        _autoCloseTimer.Start();
    }

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetWindowPos(
        IntPtr hWnd,
        IntPtr hWndInsertAfter,
        int x,
        int y,
        int cx,
        int cy,
        uint uFlags);

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _autoCloseTimer.Stop();
            _autoCloseTimer.Tick -= OnAutoCloseTick;
            _autoCloseTimer.Dispose();
        }

        base.Dispose(disposing);
    }

    private void OnAutoCloseTick(object? sender, EventArgs e)
    {
        _autoCloseTimer.Stop();
        Close();
    }

    private void OnCardClick(object? sender, EventArgs e)
    {
        try
        {
            if (!string.IsNullOrWhiteSpace(_openDirectory) && Directory.Exists(_openDirectory))
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = "explorer.exe",
                    Arguments = "\"" + _openDirectory + "\"",
                    UseShellExecute = true
                });
            }
        }
        catch
        {
            // Opening the folder is best effort; ignore any failure.
        }
        finally
        {
            Close();
        }
    }

    private static Image LoadAppIcon()
    {
        try
        {
            var stream = typeof(ToastPopupForm).Assembly
                .GetManifestResourceStream("Fenxiang.App.Assets.app.ico");
            if (stream is not null)
            {
                using (stream)
                {
                    using var icon = new Icon(stream, new Size(32, 32));
                    return icon.ToBitmap();
                }
            }
        }
        catch
        {
            // Fall back to a standard information icon below.
        }

        return SystemIcons.Information.ToBitmap();
    }
}
