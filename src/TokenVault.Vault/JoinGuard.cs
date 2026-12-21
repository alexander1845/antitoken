namespace TokenVault.Vault;

// When the Join button in Token Vault's prompt may be pressed.
//
// The game can't click the prompt, but it chooses when the prompt appears, so it could time that for a click the player is
// about to make anyway. Join therefore only works when all of this is true:
//   * the prompt has been the active window for a moment, without a break;
//   * the player hasn't clicked or pressed a key for a moment, so a run of clicks or typing meant for the game never gets through;
//   * the pointer isn't still where it was when the prompt appeared, if that happened to be on Join.
// This replaces a random position and random button order. Those only made a stray click unlikely to hit Join, and made the
// prompt harder to use every time. These rules don't depend on luck: whatever the player was clicking or typing when the
// prompt appeared has to stop first. The game can't move the pointer onto Join either (see CursorLock).
public sealed class JoinGuard(Func<long>? milliseconds = null)
{
    public const int ActiveFor = 1200, QuietFor = 600;
    private readonly Func<long> now = milliseconds ?? (() => Environment.TickCount64);
    private long? activeSince;
    private long lastInput;
    private bool pointerMustLeave;

    public bool Ready => activeSince is { } since && now() - since >= ActiveFor && now() - lastInput >= QuietFor && !pointerMustLeave;

    public void Shown(bool pointerOnJoin) => pointerMustLeave = pointerOnJoin;
    public void Activated() => activeSince = lastInput = now();
    public void Deactivated() => activeSince = null;
    public void PointerLeftJoin() => pointerMustLeave = false;

    // Every click and key press in the prompt. Ones that arrive while Join is ready are the player's answer.
    public void Input() { if (!Ready) lastInput = now(); }
}
