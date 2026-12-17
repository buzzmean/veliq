using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Globalization;
using Veliq.Desktop;
using Button = System.Windows.Controls.Button;
internal static partial class Program
{
    sealed class UpdateUiService : IServiceClient
    {
        public int Installs;
        public TaskCompletionSource<UpdateSnapshot> Waiting = new();
        public Task<T> Call<T>(string method, object? payload = null, CancellationToken cancellationToken = default)
        {
            if (method != "update.install") throw new ServiceException(ServiceFailure.NotInstalled);
            Installs++;
            return (Task<T>)(object)Waiting.Task;
        }
    }
    static void ManualUpdateButton()
    {
        var service = new UpdateUiService();
        var window = new MainWindow(new() { MinimizeToTray = false }, false, false, settings, service);
        int observed = 0;
        var id = new string('b',32);
        window.StartUpdateViewer = (session, version) =>
        {
            Require(session==id && version=="0.3.713", "Unbound progress attempt");
            observed++;
            return Task.FromResult(true);
        };
        Require(UpdateViewer.Valid(id,"0.3.713") && !UpdateViewer.Valid(id+"x","0.3.713") &&
            !UpdateViewer.Valid(id,"0.3.713 -File x") && !UpdateViewer.Valid(id,"1.7.999999"), "Invalid display protocol accepted");
        window.Show(); Pump();
        var model = (DesktopViewModel)window.DataContext;
        model.Apply(new Snapshot());
        var button = (Button)window.FindName("InstallUpdateButton");
        void CheckProgress(bool running)
        {
            Require(window.UpdateProgressCard.IsVisible && window.TransferProgress.IsVisible &&
                window.TransferProgress.IsIndeterminate == running && window.UpdateStage.Text.Length > 0 &&
                window.UpdateExplanation.Text.Length > 0,"Update feedback absent");
            var y=window.UpdateProgressCard.TransformToAncestor(window).Transform(new System.Windows.Point(0,0)).Y;
            var navigation=window.NavTop.TransformToAncestor(window).Transform(new System.Windows.Point(0,window.NavTop.ActualHeight)).Y;
            Require(y >= navigation - 1,"Progress overlaps navigation at minimum size");
        }
        void CheckUpdateCard()
        {
            var top = window.UpdateProgressCard.TranslatePoint(new System.Windows.Point(), window).Y;
            var navigation = window.NavTop.TranslatePoint(new System.Windows.Point(0,window.NavTop.ActualHeight),window).Y;
            Require(top >= navigation - 1 && window.UpdateProgressCard.ActualHeight + 1 >= window.UpdateProgressCard.DesiredSize.Height-16,
                "Update card clipped or overlaps navigation " + window.UpdateStage.Text);
        }
        {
            // Exercise the compiled BAML at the smallest supported client size.
            window.Width = 960; window.Height = 640;
            model.ApplyUpdate(new() { State = "DOWNLOADING", CurrentBuild = "712", AvailableBuild = 713, DownloadedBytes = 28568265, TotalBytes = 59120064 }); Pump();
            Require(button.IsVisible && !button.IsEnabled, "Download button state");
            CheckProgress(false);
            Require(window.UpdateStage.Text.Contains("48 %") && window.UpdateExplanation.Text.Contains("МБ"), "Byte counters");
            SaveImage(window, "manual-update-downloading");
            model.ApplyUpdate(new() { State = "DOWNLOADING", CurrentBuild = "712", AvailableBuild = 713, DownloadedBytes = 1200 }); Pump();
            CheckProgress(true);
            Require(!window.UpdateStage.Text.Contains('%'), "Unknown size has a fictitious percentage");
            model.ApplyUpdate(new() { State = "WAITING_SAFE_WINDOW", CurrentBuild = "712", AvailableBuild = 713, ManagedAutoInstall = true }); Pump();
            Require(window.UpdateProgressCard.IsVisible && !button.IsEnabled && !window.UpdateAction.IsVisible, "Managed update invites manual install");
            CheckUpdateCard();
            SaveImage(window, "manual-update-waiting");
            model.ApplyUpdate(new() { State = "INSTALL_FAILED", CurrentBuild = "712", AvailableBuild = 713 }); Pump();
            Require(window.UpdateProgressCard.IsVisible && window.UpdateAction.IsVisible, "Retry unavailable");
            CheckUpdateCard();
            SaveImage(window, "manual-update-retry");
            model.ApplyUpdate(new() { State = "READY", CurrentBuild = "712", AvailableBuild = 713, AvailableVersion = "0.3.713" }); Pump();
            Require(button.IsVisible && button.IsEnabled, "Ready button state");
            Require(ReferenceEquals(button.Parent, window.FindName("SidebarFooterActions")), "Update action must share the footer with About");
            CheckSidebarGeometry(window, button);
            button.Focus(); Pump();
            Require(button.IsKeyboardFocused, "Update action is unreachable by keyboard");
            var surface = (Border)button.Template.FindName("UpdateSurface", button);
            Brush(surface.Background, "#FFFFFFFF", "Ready update circle must have a light surface");
            Brush(button.Foreground, "#FF0A0A0B", "Update glyph must contrast with the surface");
            Brush(surface.BorderBrush, "#FFF0502A", "Keyboard focus has no visible outline");
            Require(ToolTipService.GetShowOnDisabled(button), "Download progress tooltip is unavailable while the button is disabled");
            Require(window.FindName("YouTubeLocalPanel") is null, "Experimental YouTube settings remain visible");
            Require(((FrameworkElement)window.FindName("ActivationCertificates")).Visibility == Visibility.Collapsed, "Certificate dates exposed in normal settings");
            Require(window.FindName("PlannedGameOptimization") is Border && window.FindName("PlannedSystemOptimization") is Border, "Planned features must be labelled non-interactive items");
            CheckSidebarGeometry(window,button);
            var position=window.UpdateProgressCard.TransformToAncestor(window).Transform(new System.Windows.Point(0,0)).Y;
            Require(position >= window.NavTop.TransformToAncestor(window).Transform(new System.Windows.Point(0,window.NavTop.ActualHeight)).Y-1,"Ready card overlaps navigation");
            SaveImage(window, "manual-update-ready");
            SaveImage((FrameworkElement)window.FindName("SidebarRail"), "sidebar-minimum");
            window.Width = 1180; window.Height = 780; Pump();
            CheckSidebarGeometry(window, button);
            SaveImage(window, "sidebar-normal");
            window.Width = 1440; window.Height = 960;
            ((FrameworkElement)window.Content).LayoutTransform = new ScaleTransform(1.5, 1.5); Pump();
            CheckSidebarGeometry(window, button);
            SaveImage(window, "sidebar-content-scale150");
            ((FrameworkElement)window.Content).LayoutTransform = Transform.Identity;
            window.Width = 960; window.Height = 640; Pump();
            var about = (Button)((System.Windows.Controls.Panel)window.FindName("NavBottom")).Children[0];
            about.RaiseEvent(new RoutedEventArgs(Button.ClickEvent)); Pump();
            Require(Nav.GetIsCurrent(about) && ((FrameworkElement)window.FindName("About")).IsVisible, "Footer About navigation lost its selected state");
            window.ShowPage("Home"); Pump();
        }
        Require(service.Installs == 0, "Opening the window triggered installation");
        button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent)); Pump();
        Require(service.Installs == 1 && !button.IsEnabled, "Button did not reach the owner install request");
        CheckProgress(true);
        Require(observed == 0 && window.UpdateStage.Text.Contains("Проверяем"), "No immediate acknowledgement");
        SaveImage(window, "manual-update-checking");
        var installing = new UpdateSnapshot { State = "INSTALLING", CurrentBuild="712",AvailableBuild=713,AvailableVersion="0.3.713",Attempt=id };
        service.Waiting.SetResult(installing);
        Pump();
        model.ApplyUpdate(installing with {DownloadedBytes=400});
        CheckProgress(true);
        Require(observed == 1 && window.UpdateStage.Text.Contains("Установка"), "Missing or duplicate display process");
        SaveImage(window, "manual-update-installing");
        model.SetUnavailable(new Exception()); Pump();
        Require(window.UpdateProgressCard.IsVisible && !window.TransferProgress.IsVisible && !window.UpdateAction.IsVisible,"Restart erased progress");
        SaveImage(window, "manual-update-interrupted");
        model.ApplyUpdate(new() { State = "DISABLED" }); Pump();
        Require(!button.IsVisible, "Managed image exposes update action");
        model.ApplyUpdate(new() { State = "INSTALL_FAILED", CurrentBuild = "713", AvailableBuild = 713 }); Pump();
        Require(!button.IsVisible, "Old failure advertises the already installed build");
        SaveImage(window, "manual-update-current");
        window.Exit(); Pump(); Pass("Footer update circle, uncut planned labels and aligned badges at minimum/normal/150% content scale; current and club hiding");
    }
    static void CheckSidebarGeometry(MainWindow window, Button button)
    {
        System.Windows.Rect Bounds(FrameworkElement element) => element.TransformToAncestor(window).TransformBounds(new System.Windows.Rect(0, 0, element.ActualWidth, element.ActualHeight));
        var rail = Bounds((FrameworkElement)window.FindName("SidebarRail"));
        var footer = Bounds((FrameworkElement)window.FindName("SidebarFooterActions"));
        var status = Bounds((FrameworkElement)window.FindName("SidebarStatus"));
        var update = Bounds(button);
        CheckNavigationAlignment(window);
        Require(button.ActualWidth == 28 && button.ActualHeight == 28, "Update circle inherited a minimum height and became an oval");
        Require(footer.Bottom <= status.Top && update.Top >= footer.Top && update.Bottom <= footer.Bottom, "Update overlaps the connection status");
        Require(update.Right < rail.Right && update.Left > rail.Left, "Update control is clipped by the rail");
        System.Windows.Rect? previousBadge = null;
        foreach (var suffix in new[] { "Game", "System" })
        {
            var row = (Border)window.FindName("Planned" + suffix + "Optimization");
            var label = (TextBlock)window.FindName("Planned" + suffix + "Label");
            var badge = (Border)window.FindName("Planned" + suffix + "Badge");
            var text = new FormattedText(label.Text, CultureInfo.GetCultureInfo("ru-RU"), System.Windows.FlowDirection.LeftToRight,
                new Typeface(label.FontFamily, label.FontStyle, label.FontWeight, label.FontStretch), label.FontSize, label.Foreground,
                VisualTreeHelper.GetDpi(label).PixelsPerDip);
            Require(row.ActualHeight == 40 && label.ActualWidth >= text.WidthIncludingTrailingWhitespace - 0.5 && label.ActualHeight <= text.Height + 1,
                "Planned navigation label wraps or is cut: " + label.Text);
            var labelBounds = Bounds(label); var badgeBounds = Bounds(badge);
            Require(labelBounds.Right <= badgeBounds.Left && badgeBounds.Right < rail.Right, "Coming-soon badge overlaps or leaves the rail");
            Require(Math.Abs(labelBounds.Top + labelBounds.Height / 2 - badgeBounds.Top - badgeBounds.Height / 2) < 1, "Coming-soon badge is not vertically aligned with its label");
            if (previousBadge is { } previous) Require(Math.Abs(previous.Right - badgeBounds.Right) < 0.5, "Coming-soon badges use different right columns");
            previousBadge = badgeBounds;
        }
    }
    static void CheckNavigationAlignment(MainWindow window)
    {
        System.Windows.Rect Bounds(FrameworkElement element) => element.TransformToAncestor(window).TransformBounds(new System.Windows.Rect(0, 0, element.ActualWidth, element.ActualHeight));
        var top = (StackPanel)window.FindName("NavTop");
        var about = (Button)((StackPanel)window.FindName("NavBottom")).Children[0];
        var first = top.Children.OfType<Button>().First();
        first.ApplyTemplate();
        var firstIcon = (System.Windows.Shapes.Path)first.Template.FindName("NavIconGlyph", first);
        var firstFrame = (FrameworkElement)first.Template.FindName("NavIconFrame", first);
        var firstLabel = (ContentPresenter)first.Template.FindName("NavLabelContent", first);
        var iconColumn = Bounds(firstFrame); var labelColumn = Bounds(firstLabel);
        System.Windows.Rect? previous = null;
        double? gap = null;
        foreach (var row in top.Children.OfType<FrameworkElement>().Append(about))
        {
            System.Windows.Shapes.Path icon;
            FrameworkElement frame;
            FrameworkElement label;
            if (row is Button entry)
            {
                entry.ApplyTemplate();
                icon = (System.Windows.Shapes.Path)entry.Template.FindName("NavIconGlyph", entry);
                frame = (FrameworkElement)entry.Template.FindName("NavIconFrame", entry);
                label = (ContentPresenter)entry.Template.FindName("NavLabelContent", entry);
            }
            else
            {
                var suffix = row.Name == "PlannedGameOptimization" ? "Game" : "System";
                icon = (System.Windows.Shapes.Path)window.FindName("Planned" + suffix + "Icon");
                frame = (FrameworkElement)window.FindName("Planned" + suffix + "IconFrame");
                label = (TextBlock)window.FindName("Planned" + suffix + "Label");
                Require(((TextBlock)label).FontSize == first.FontSize, "Planned text uses a different navigation size");
            }
            var rowBounds = Bounds(row); var iconBounds = Bounds(icon); var frameBounds = Bounds(frame); var labelBounds = Bounds(label);
            Require(Math.Abs(row.ActualHeight - first.ActualHeight) < 0.01, "Navigation row heights differ");
            Require(Math.Abs(frameBounds.Left - iconColumn.Left) < 0.5 && Math.Abs(labelBounds.Left - labelColumn.Left) < 0.5,
                "Navigation icons and labels do not share their columns");
            Require(Math.Abs(frameBounds.Width - iconColumn.Width) < 0.5 && Math.Abs(frameBounds.Height - iconColumn.Height) < 0.5 &&
                Math.Abs(icon.StrokeThickness - firstIcon.StrokeThickness) < 0.01, "Navigation icon frames or stroke widths differ: " + row.Name);
            Require(iconBounds.Left >= frameBounds.Left - 0.5 && iconBounds.Right <= frameBounds.Right + 0.5 &&
                iconBounds.Top >= frameBounds.Top - 0.5 && iconBounds.Bottom <= frameBounds.Bottom + 0.5 &&
                Math.Abs(iconBounds.Left + iconBounds.Width / 2 - frameBounds.Left - frameBounds.Width / 2) < 1,
                "Navigation glyph is clipped or not centred within its frame: " + row.Name);
            Require(Math.Abs(iconBounds.Top + iconBounds.Height / 2 - rowBounds.Top - rowBounds.Height / 2) < 1 &&
                Math.Abs(labelBounds.Top + labelBounds.Height / 2 - rowBounds.Top - rowBounds.Height / 2) < 1,
                "Navigation icon or label is not centred within its row");
            if (!ReferenceEquals(row, about))
            {
                if (previous is { } prior)
                {
                    var nextGap = rowBounds.Top - prior.Bottom;
                    if (gap is { } expected) Require(Math.Abs(nextGap - expected) < 0.5, "Navigation row spacing differs");
                    gap ??= nextGap;
                }
                previous = rowBounds;
            }
        }
    }
}
