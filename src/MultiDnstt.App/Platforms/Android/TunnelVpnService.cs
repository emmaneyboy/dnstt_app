using System.Net.Sockets;
using System.Runtime.InteropServices;
using Android.App;
using Android.Content;
using Android.Net;
using Android.OS;
using Java.Net;
using AndroidApplication = global::Android.App.Application;
using OperationCanceledException = System.OperationCanceledException;

namespace MultiDnstt.App.Platforms.Android;

[Service(
    Name = "org.multidnstt.android.TunnelVpnService",
    Permission = "android.permission.BIND_VPN_SERVICE",
    Exported = true)]
public sealed class TunnelVpnService : VpnService
{
    private const string StartAction = "org.multidnstt.android.action.START_VPN";
    private const string StopAction = "org.multidnstt.android.action.STOP_VPN";
    private const string NotificationChannelId = "multidnstt-vpn";
    private const int NotificationId = 7021;
    private static readonly object StateLock = new();
    private static TunnelProfile? _pendingProfile;
    private static TaskCompletionSource<int>? _startCompletion;
    private static TunnelVpnService? _instance;

    private TunnelController? _tunnel;
    private ParcelFileDescriptor? _tun;
    private int _engineFileDescriptor = -1;
    private readonly SemaphoreSlim _lifecycle = new(1, 1);
    private readonly CancellationTokenSource _lifetime = new();
    private Task? _stopTask;

    [DllImport("tun2socks", EntryPoint = "StartTun2Socks", CallingConvention = CallingConvention.Cdecl)]
    private static extern int StartTun2Socks(int tunFileDescriptor, int socksPort);

    [DllImport("tun2socks", EntryPoint = "StopTun2Socks", CallingConvention = CallingConvention.Cdecl)]
    private static extern int StopTun2Socks();

    public static event Action<string>? LogMessage;
    public static event Action<string>? StateChanged;
    public static bool IsActive
    {
        get
        {
            lock (StateLock)
            {
                return _instance is not null && _instance._engineFileDescriptor >= 0;
            }
        }
    }

    public static async Task<int> StartVpnAsync(TunnelProfile profile)
    {
        if (Build.VERSION.SdkInt < BuildVersionCodes.Tiramisu)
        {
            throw new PlatformNotSupportedException(
                "Full-device VPN requires Android 13 or later for resolver-route exclusion.");
        }
        if (!TunnelProfile.TryParseResolver(profile.Resolver, out _, out _))
        {
            throw new InvalidOperationException(
                "The DNSTT resolver must be an IPv4 or IPv6 literal with a port so its route can bypass the VPN.");
        }

        Task<int> startTask;
        lock (StateLock)
        {
            if (_instance is not null || _startCompletion is not null)
            {
                throw new InvalidOperationException("A VPN session is already starting or running.");
            }
            _pendingProfile = profile;
            _startCompletion = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            startTask = _startCompletion.Task;
        }

        try
        {
            var intent = new Intent(AndroidApplication.Context, typeof(TunnelVpnService));
            intent.SetAction(StartAction);
            AndroidApplication.Context.StartForegroundService(intent);
            return await startTask.WaitAsync(TimeSpan.FromMinutes(3));
        }
        catch
        {
            lock (StateLock)
            {
                _pendingProfile = null;
                _startCompletion = null;
            }
            TunnelVpnService? service;
            lock (StateLock)
            {
                service = _instance;
            }
            if (service is not null)
            {
                await service.StopTunnelAsync();
            }
            throw;
        }
    }

    public static async Task StopVpnAsync()
    {
        TunnelVpnService? service;
        lock (StateLock)
        {
            service = _instance;
        }
        if (service is not null)
        {
            await service.StopTunnelAsync();
            return;
        }

        var intent = new Intent(AndroidApplication.Context, typeof(TunnelVpnService));
        intent.SetAction(StopAction);
        AndroidApplication.Context.StartService(intent);
    }

    public override void OnCreate()
    {
        base.OnCreate();
        lock (StateLock)
        {
            _instance = this;
        }
        CreateNotificationChannel();
    }

    public override StartCommandResult OnStartCommand(Intent? intent, StartCommandFlags flags, int startId)
    {
        if (intent?.Action == StopAction)
        {
            _ = StopTunnelAsync();
            return StartCommandResult.NotSticky;
        }

        StartForeground(NotificationId, CreateNotification());
        TunnelProfile? profile;
        lock (StateLock)
        {
            profile = _pendingProfile;
            _pendingProfile = null;
        }
        if (profile is null)
        {
            CompleteStart(new InvalidOperationException("VPN start request did not contain an in-memory profile."));
            _ = StopTunnelAsync();
            return StartCommandResult.NotSticky;
        }
        _ = StartTunnelAsync(profile, _lifetime.Token);
        return StartCommandResult.NotSticky;
    }

    private async Task StartTunnelAsync(TunnelProfile profile, CancellationToken cancellationToken)
    {
        await _lifecycle.WaitAsync();
        try
        {
            if (Build.VERSION.SdkInt < BuildVersionCodes.Tiramisu)
            {
                throw new PlatformNotSupportedException(
                    "This Android version cannot safely exclude the DNSTT resolver from the VPN route.");
            }
            if (VpnService.Prepare(this) is not null)
            {
                throw new InvalidOperationException("Android VPN consent has not been granted.");
            }
            if (!TunnelProfile.TryParseResolver(profile.Resolver, out var resolver, out _))
            {
                throw new InvalidOperationException("Unsupported DNSTT resolver format; use an IP literal and port.");
            }

            var controller = new TunnelController(Log);
            _tunnel = controller;
            Log("Starting DNSTT and SSH transports.");
            await controller.StartAsync(profile, cancellationToken);

            var builder = new VpnService.Builder(this)
                .SetSession("MultiDnstt")
                .SetMtu(1500)
                .AddAddress("10.111.0.2", 32)
                .AddAddress("fd11:4d44:4e53::2", 128)
                .AddDnsServer("10.111.0.1")
                .AddRoute("0.0.0.0", 0)
                .AddRoute("::", 0);
            var resolverInetAddress = InetAddress.GetByAddress(resolver.GetAddressBytes());
            var resolverPrefix = resolver.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
            builder.ExcludeRoute(new IpPrefix(resolverInetAddress, resolverPrefix));

            _tun = builder.Establish()
                ?? throw new IOException("Android could not establish the VPN TUN interface.");
            using var duplicate = ParcelFileDescriptor.Dup(_tun.FileDescriptor);
            _engineFileDescriptor = duplicate.DetachFd();
            var result = StartTun2Socks(_engineFileDescriptor, 10808);
            if (result != 0)
            {
                _engineFileDescriptor = -1;
                throw new IOException($"The Android TUN-to-SOCKS engine failed to start (code {result}).");
            }

            Log($"VPN data plane active; {controller.ReadyCloneCount} SSH clones ready. DNS UDP is relayed as DNS-over-TCP.");
            StateChanged?.Invoke("VPN connected");
            CompleteStart(null, controller.ReadyCloneCount);
        }
        catch (Exception ex)
        {
            Log($"VPN start failed: {ex.Message}");
            StateChanged?.Invoke("Connection failed");
            CompleteStart(ex);
            _ = StopTunnelAsync(completeStart: false);
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    private void CompleteStart(Exception? error, int cloneCount = 0)
    {
        TaskCompletionSource<int>? completion;
        lock (StateLock)
        {
            completion = _startCompletion;
            _startCompletion = null;
        }

        if (error is null)
        {
            completion?.TrySetResult(cloneCount);
        }
        else
        {
            completion?.TrySetException(error);
        }
    }

    private Task StopTunnelAsync(bool completeStart = true)
    {
        lock (StateLock)
        {
            _stopTask ??= Task.Run(() => StopTunnelCoreAsync(completeStart));
            return _stopTask;
        }
    }

    private async Task StopTunnelCoreAsync(bool completeStart)
    {
        await _lifetime.CancelAsync();
        await _lifecycle.WaitAsync();
        try
        {
            try
            {
                if (_engineFileDescriptor >= 0)
                {
                    var engineFileDescriptor = _engineFileDescriptor;
                    _engineFileDescriptor = -1;
                    try
                    {
                        var result = StopTun2Socks();
                        if (result != 0)
                        {
                            Log($"TUN-to-SOCKS engine shutdown returned code {result}.");
                        }
                    }
                    catch
                    {
                        try { ParcelFileDescriptor.AdoptFd(engineFileDescriptor).Close(); }
                        catch (IOException) { }
                        throw;
                    }
                }
            }
            catch (Exception ex)
            {
                Log($"TUN-to-SOCKS engine shutdown failed: {ex.Message}");
            }

            if (_tun is not null)
            {
                try { _tun.Close(); } catch (IOException) { }
                _tun.Dispose();
                _tun = null;
            }
            if (_tunnel is not null)
            {
                try { await _tunnel.DisposeAsync(); }
                catch (Exception ex) { Log($"Tunnel cleanup failed: {ex.Message}"); }
                _tunnel = null;
            }

            if (completeStart)
            {
                CompleteStart(new OperationCanceledException("VPN startup was stopped."));
            }
            StopForeground(StopForegroundFlags.Remove);
            StopSelf();
            lock (StateLock)
            {
                if (ReferenceEquals(_instance, this))
                {
                    _instance = null;
                }
            }
            Log(completeStart ? "VPN stopped." : "VPN startup cleanup complete.");
            if (completeStart)
            {
                StateChanged?.Invoke("Disconnected");
            }
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    public override void OnRevoke()
    {
        _ = StopTunnelAsync();
        base.OnRevoke();
    }

    public override void OnDestroy()
    {
        _ = StopTunnelAsync();
        base.OnDestroy();
    }

    private void Log(string message) => LogMessage?.Invoke(message);

    private void CreateNotificationChannel()
    {
        if (Build.VERSION.SdkInt < BuildVersionCodes.O)
        {
            return;
        }

        var manager = (NotificationManager?)GetSystemService(NotificationService);
        manager?.CreateNotificationChannel(new NotificationChannel(
            NotificationChannelId,
            "MultiDnstt VPN",
            NotificationImportance.Low));
    }

    private Notification CreateNotification()
    {
        var builder = Build.VERSION.SdkInt >= BuildVersionCodes.O
            ? new Notification.Builder(this, NotificationChannelId)
            : new Notification.Builder(this);
        return builder
            .SetContentTitle("MultiDnstt VPN")
            .SetContentText("Proxying TCP and DNS through the SSH tunnel")
            .SetSmallIcon(global::Android.Resource.Drawable.IcDialogInfo)
            .SetOngoing(true)
            .Build();
    }
}
