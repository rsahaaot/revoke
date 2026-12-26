"""Render all paper figures as 300-dpi PNGs.

House rule for this version: grayscale only (black / white / grey), with pattern,
line-style, and marker-shape encoding instead of hue. The single exception is the
reference architecture, where the components that are REVOKE's own contribution
are shaded light blue and everything standard is grey; the paper text states this
color code.
"""
import os
import json
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
import matplotlib.patches as mpatches
import numpy as np

R = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "results")
F = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "figures")
os.makedirs(F, exist_ok=True)

# grayscale ramp
K0, K1, K2, K3, K4 = "#000000", "#3a3a3a", "#7a7a7a", "#b5b5b5", "#e8e8e8"
GRID = "#d0d0d0"
# the only non-grey ink: REVOKE contribution highlight in the architecture
BLUE_FILL, BLUE_EDGE = "#cfe1f5", "#2f5c8f"

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 9, "axes.edgecolor": K1,
    "axes.linewidth": 0.8, "axes.labelcolor": K0, "text.color": K0,
    "xtick.color": K1, "ytick.color": K1, "axes.grid": True,
    "grid.color": GRID, "grid.linewidth": 0.6, "axes.axisbelow": True,
    "figure.dpi": 300, "savefig.dpi": 300, "savefig.bbox": "tight",
    "hatch.linewidth": 0.6,
})


def stats():
    return json.load(open(os.path.join(R, "stats.json")))


# --------------------------------------------------------------------------
def _wbox():
    return dict(facecolor="white", edgecolor="none", pad=0.6)


# architecture palette: one light blue (REVOKE fills only); everything else
# black / white / grey, and every text label is black.
A_INK = "#111111"        # all text and REVOKE borders (black)
A_GREY = "#8c8c8c"       # standard box borders, trust band
A_BLUE = "#cfe3f7"       # the single blue: REVOKE fills
A_BAND = "#eef1f4"       # trust-boundary band


def fig_architecture():
    fig, ax = plt.subplots(figsize=(7.3, 4.7))
    ax.set_xlim(0, 100); ax.set_ylim(0, 74); ax.axis("off")

    def shadow_box(x, y, w, h, fc, ec, lw=1.0, rad=1.3, z=3):
        ax.add_patch(FancyBboxPatch((x + 0.5, y - 0.7), w, h,
                     boxstyle=f"round,pad=0.3,rounding_size={rad}",
                     linewidth=0, facecolor="#000000", alpha=0.08, zorder=z - 1))
        ax.add_patch(FancyBboxPatch((x, y), w, h,
                     boxstyle=f"round,pad=0.3,rounding_size={rad}",
                     linewidth=lw, edgecolor=ec, facecolor=fc, zorder=z))

    def label(x, y, t, fs=8.0, bold=False, style="normal"):
        ax.text(x, y, t, ha="center", va="center", fontsize=fs, color=A_INK,
                fontweight="bold" if bold else "normal", style=style, zorder=6)

    def badge(x, y, n):
        ax.add_patch(mpatches.Circle((x, y), 1.7, facecolor="#ffffff",
                     edgecolor=A_INK, linewidth=1.0, zorder=8))
        ax.text(x, y, str(n), ha="center", va="center", fontsize=6.6,
                color=A_INK, fontweight="bold", zorder=9)

    def arrow(x1, y1, x2, y2, ec=A_INK, lw=1.2, z=4):
        ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>",
                     mutation_scale=12, lw=lw, color=ec, zorder=z,
                     connectionstyle="arc3,rad=0", shrinkA=3, shrinkB=3))

    # ---- planes and trust boundary -------------------------------------
    ax.add_patch(mpatches.Rectangle((44.5, 3), 3.4, 64, facecolor=A_BAND,
                 edgecolor="none", zorder=0))
    # place the rotated label in the clear band between the step-1 and step-3
    # crossings (y=59.7 and y=29.7) so it never overlaps a flow arrow
    ax.text(46.2, 45, "trust boundary", rotation=90, ha="center", va="center",
            fontsize=6.6, color=A_INK, zorder=1)
    ax.text(21, 71.5, "UNTRUSTED PLANE", ha="center", fontsize=8.2,
            color=A_INK, fontweight="bold")
    ax.text(74, 71.5, "TRUSTED ENFORCEMENT PLANE", ha="center", fontsize=8.2,
            color=A_INK, fontweight="bold")

    # ---- untrusted actors (standard: white fill, grey border) ----------
    shadow_box(5, 55, 25, 9.5, "#ffffff", A_GREY)
    label(17.5, 59.7, "User / tenant admin", 8.0, bold=True)
    label(17.5, 56.8, "grants, narrows, revokes", 6.8)
    shadow_box(5, 40, 25, 9.5, "#ffffff", A_GREY)
    label(17.5, 44.7, "LLM planner / agents", 8.0, bold=True)
    label(17.5, 41.8, "proposes typed tool calls", 6.8)
    shadow_box(5, 25, 25, 9.5, "#ffffff", A_GREY)
    label(17.5, 29.7, "Orchestrator / queue", 8.0, bold=True)
    label(17.5, 26.8, "persist, retry, deliver", 6.8)

    # ---- policy authority (standard) -----------------------------------
    shadow_box(51, 55, 25, 9.5, "#ffffff", A_GREY)
    label(63.5, 59.7, "Policy authority", 8.0, bold=True)
    label(63.5, 56.8, "lineage \u00b7 revision clock", 6.8)

    # ---- REVOKE managed resource adapter (filled blue, black border) ---
    cx, cy, cw, ch = 51, 14, 46, 34
    shadow_box(cx, cy, cw, ch, A_BLUE, A_INK, lw=1.3, rad=1.6)
    label(cx + cw / 2, cy + ch - 3.6, "Managed resource adapter  (REVOKE)",
          8.2, bold=True)
    ax.plot([cx + 2.5, cx + cw - 2.5], [cy + ch - 6.6, cy + ch - 6.6],
            color=A_INK, lw=0.8, zorder=6)

    # three internal modules (white) with in-transaction flow
    mod_y, mod_h = cy + 9.5, 13
    mods = [(cx + 2.5, "Validate\nlineage"), (cx + 17, "Key-fence\n(epoch)"),
            (cx + 31.5, "Commit +\nidempotency\nledger")]
    mw = 12.5
    for i, (mx, mt) in enumerate(mods):
        ax.add_patch(FancyBboxPatch((mx, mod_y), mw, mod_h,
                     boxstyle="round,pad=0.25,rounding_size=1.0",
                     linewidth=1.0, edgecolor=A_INK, facecolor="#ffffff", zorder=5))
        ax.text(mx + mw / 2, mod_y + mod_h / 2, mt, ha="center", va="center",
                fontsize=7.4, color=A_INK, zorder=6)
        if i < 2:
            ax.add_patch(FancyArrowPatch((mx + mw, mod_y + mod_h / 2),
                         (mods[i + 1][0], mod_y + mod_h / 2), arrowstyle="-|>",
                         mutation_scale=9, lw=1.0, color=A_INK, zorder=6))

    # "one serializable transaction" under-bracket spanning the modules
    bx1, bx2, by = cx + 2.5, cx + 43, cy + 6.8
    ax.plot([bx1, bx1, bx2, bx2], [by + 1, by, by, by + 1], color=A_INK,
            lw=1.0, zorder=5)
    ax.plot([(bx1 + bx2) / 2, (bx1 + bx2) / 2], [by, by - 1], color=A_INK,
            lw=1.0, zorder=5)
    ax.text((bx1 + bx2) / 2, by - 3.0, "one serializable transaction",
            ha="center", va="center", fontsize=7.2, color=A_INK, style="italic",
            zorder=6)

    # ---- multi-domain coordinator (filled blue, black border) ----------
    shadow_box(57, 2.5, 34, 7.5, A_BLUE, A_INK, lw=1.2)
    label(74, 7.3, "Multi-domain coordinator", 7.8, bold=True)
    label(74, 4.4, "monotonic fence barrier", 6.8)

    # ---- flow arrows (all orthogonal, all black) with numbered steps ----
    arrow(30, 59.7, 51, 59.7)                       # user -> authority (horiz)
    badge(40.5, 59.7, 1)
    ax.text(40.5, 62.6, "manage grants", ha="center", fontsize=6.6, color=A_INK,
            zorder=6, bbox=_wbox())

    arrow(30, 29.7, 51, 29.7)                        # orchestrator -> adapter (horiz)
    badge(40.5, 29.7, 3)
    ax.text(40.5, 32.6, "dispatch bound intent", ha="center", fontsize=6.6,
            color=A_INK, zorder=6, bbox=_wbox())
    arrow(17.5, 40, 17.5, 34.5, lw=1.0)             # planner -> orchestrator (vert)
    ax.text(20.6, 37.2, "propose", ha="left", fontsize=6.4, color=A_INK,
            zorder=6, bbox=_wbox())

    arrow(63.5, 55, 63.5, 48.2)                      # authority -> adapter (vert)
    badge(63.5, 51.5, 2)
    ax.text(66.6, 51.5, "lineage + revision", ha="left", fontsize=6.4,
            color=A_INK, zorder=6, bbox=_wbox())

    arrow(74, 10, 74, 14)                            # coordinator -> adapter (vert)
    badge(78.4, 12.0, 4)
    ax.text(82.2, 12.0, "install fences", ha="left", fontsize=6.4, color=A_INK,
            zorder=6, bbox=_wbox())

    # ---- legend --------------------------------------------------------
    lg = mpatches.Patch(facecolor=A_BLUE, edgecolor=A_INK,
                        label="REVOKE's novelty (filled light blue)")
    lg2 = mpatches.Patch(facecolor="#ffffff", edgecolor=A_GREY,
                         label="existing / standard component")
    ax.legend(handles=[lg, lg2], loc="lower left", fontsize=7.0, frameon=False,
              handlelength=1.3, borderaxespad=0.2, bbox_to_anchor=(0.0, 0.0))
    fig.savefig(os.path.join(F, "fig_architecture.png"))
    plt.close(fig)


def fig_background():
    """Section 2 background: the agent authority lifecycle and the gap."""
    fig, ax = plt.subplots(figsize=(7.0, 2.9))
    ax.set_xlim(0, 100); ax.set_ylim(0, 40); ax.axis("off")

    stages = ["Grant\nissued", "Plan +\ndelegate", "Enqueue /\npersist",
              "Crash +\nretry", "Effect\ncommits"]
    xs = [6, 25, 44, 63, 82]
    w = 15
    for i, (x, s) in enumerate(zip(xs, stages)):
        fc = K4 if i < 4 else "#ffffff"
        ec = K1
        ax.add_patch(FancyBboxPatch((x, 30), w, 8,
                     boxstyle="round,pad=0.3,rounding_size=1.0",
                     linewidth=1.1, edgecolor=ec, facecolor=fc, zorder=3))
        ax.text(x + w / 2, 34, s, ha="center", va="center", fontsize=7.6, zorder=4)
        if i < 4:
            ax.add_patch(FancyArrowPatch((x + w, 34), (xs[i + 1], 34),
                         arrowstyle="-|>", mutation_scale=10, lw=1.0, color=K1))

    # revision / time axis
    ax.annotate("", xy=(98, 14), xytext=(4, 14),
                arrowprops=dict(arrowstyle="-|>", color=K1, lw=1.1))
    ax.text(80, 22.0, "policy revision / serialization order $\\rightarrow$",
            fontsize=7.2, color=K1, ha="center")

    # grant-valid region (light grey) then revoke
    gx = xs[0] + w / 2          # grant issued near first stage
    rx = 60                      # revoke happens here
    cx = xs[4] + w / 2           # commit near last stage
    ax.add_patch(mpatches.Rectangle((gx, 12.6), rx - gx, 2.8, facecolor=K4,
                 edgecolor=K1, lw=0.6, zorder=2))
    ax.text((gx + rx) / 2, 17.4, "grant valid", ha="center", fontsize=7.0, color=K1)
    for x, lab, mk in [(gx, "grant", "o"), (rx, "revoke", "s"), (cx, "commit", "^")]:
        ax.plot([x], [14], marker=mk, ms=9, markerfacecolor="white",
                markeredgecolor=K0, markeredgewidth=1.5, zorder=5)
        ax.text(x, 9.0, lab, ha="center", fontsize=7.2, color=K0)

    # the gap: dispatch decision at dx, commit at cx
    dx = 46
    ax.plot([dx, dx], [14, 24], color=K2, lw=0.8, ls=(0, (3, 2)))
    ax.text(dx, 25.2, "dispatch-time check\n(sees valid grant)", ha="center",
            fontsize=6.8, color=K1)
    ax.add_patch(mpatches.Rectangle((rx, 13.0), cx - rx, 2.0, facecolor=K2,
                 edgecolor="none", alpha=0.45, hatch="////", zorder=4))
    ax.annotate("authorization gap: effect commits after revocation",
                xy=((rx + cx) / 2, 13.6), xytext=((rx + cx) / 2 - 2, 4.2),
                ha="center", fontsize=6.9, color=K0,
                arrowprops=dict(arrowstyle="-", color=K1, lw=0.7))
    fig.savefig(os.path.join(F, "fig_background.png"))
    plt.close(fig)


def fig_etac():
    """Section 3: ETAC concept. Each effect is validated against the authority
    state at its own serialization position."""
    fig, ax = plt.subplots(figsize=(7.0, 3.0))
    ax.set_xlim(0, 100); ax.set_ylim(0, 40); ax.axis("off")

    x0 = 30  # axes start here; lane labels sit entirely to the left of x0
    ax.annotate("", xy=(98, 30), xytext=(x0, 30),
                arrowprops=dict(arrowstyle="-|>", color=K1, lw=1.1))
    ax.annotate("", xy=(98, 11), xytext=(x0, 11),
                arrowprops=dict(arrowstyle="-|>", color=K1, lw=1.1))
    ax.text(27, 30, "Authority\nrevision order", ha="right", va="center",
            fontsize=7.6, color=K0)
    ax.text(27, 11, "Resource\nserialization order", ha="right", va="center",
            fontsize=7.6, color=K0)

    # policy events on the authority lane
    for x, lab, mk in [(40, "grant $g$ (rev 1)", "o"), (66, "revoke $g$ (rev 2)", "s")]:
        ax.plot([x], [30], marker=mk, ms=9, markerfacecolor="white",
                markeredgecolor=K0, markeredgewidth=1.5, zorder=5)
        ax.text(x, 34.8, lab, ha="center", fontsize=7.0, color=K1, zorder=6, bbox=_wbox())

    # effects on the resource lane
    for x, lab in [(52, "$o_1$"), (84, "$o_2$")]:
        ax.plot([x], [11], marker="^", ms=9, markerfacecolor="white",
                markeredgecolor=K0, markeredgewidth=1.5, zorder=5)
        ax.text(x, 6.2, lab, ha="center", fontsize=8.0, color=K0)

    # map each effect up to the authority state at its serialization position;
    # the verdict label sits centred on the connector with a white backing
    for x, verdict in [(52, r"$\mathrm{Valid}(o_1,s)=\top$" + "\nallow"),
                       (84, r"$\mathrm{Valid}(o_2,s)=\bot$" + "\ndeny")]:
        ax.plot([x, x], [11.8, 29.2], color=K2, lw=0.8, ls=(0, (3, 2)), zorder=2)
        ax.text(x, 20.5, verdict, ha="center", va="center", fontsize=7.0,
                color=K0, zorder=6, bbox=_wbox())

    # the revocation cut
    ax.plot([66, 66], [11, 30], color=K0, lw=1.0, ls=(0, (2, 2)), zorder=1)
    ax.text(64, 2.0, "revocation cut: effects right of here see the revoked state",
            ha="center", fontsize=7.0, color=K0)
    fig.savefig(os.path.join(F, "fig_etac.png"))
    plt.close(fig)


# --------------------------------------------------------------------------
def fig_counterexample():
    fig, ax = plt.subplots(figsize=(7.0, 2.6))
    ax.set_xlim(0, 10); ax.set_ylim(0, 3.6); ax.axis("off")
    y = 1.9
    ax.annotate("", xy=(9.8, y), xytext=(0.2, y),
                arrowprops=dict(arrowstyle="-|>", color=K1, lw=1.1))
    ax.text(9.75, y - 0.33, "serialization order", fontsize=7.2, color=K1, ha="right")

    # three events; markers differ in shape, all grayscale; labels staggered
    pts = [
        (1.6, "o", "State 1: Prepare", "decision cached: ALLOW  (rev 1)", "up", 0),
        (5.0, "s", "State 2: RevokeEffective (rev 1 -> 2)", "", "down", 0),
        (8.4, "^", "State 3: CommitAttempt", "weak commits at rev 2;  REVOKE denies", "up", 0),
    ]
    for x, mk, top, bot, side, tdx in pts:
        ax.plot([x], [y], marker=mk, ms=11, color=K0, zorder=5,
                markerfacecolor="white", markeredgecolor=K0, markeredgewidth=1.6)
        if side == "up":
            ax.text(x, y + 0.95, top, ha="center", fontsize=8.0, color=K0, fontweight="bold")
            ax.text(x, y - 0.62, bot, ha="center", fontsize=7.4, color=K1)
        else:
            ax.text(x, y - 1.18, top, ha="center", fontsize=8.0, color=K0, fontweight="bold")

    # revocation cut marker, placed clear of the event labels
    ax.plot([5.0, 5.0], [y, y + 1.62], color=K1, lw=0.9, ls=(0, (3, 2)))
    ax.text(5.0, y + 1.80, "revocation cut", ha="center", fontsize=7.6, color=K0)
    # unsafe window shading (grey), on the axis between the cut and the commit
    ax.add_patch(mpatches.Rectangle((5.0, y - 0.22), 3.4, 0.44, facecolor=K3,
                 edgecolor="none", alpha=0.55, zorder=1))
    ax.text(6.7, y + 0.33, "weak-baseline unsafe window", ha="center",
            fontsize=7.0, color=K0)
    fig.savefig(os.path.join(F, "fig_counterexample.png"))
    plt.close(fig)


# --------------------------------------------------------------------------
def fig_security_overall():
    s = stats()["E2"]["overall"]
    order = ["B0", "B1", "B2", "B3", "B4", "R-A"]
    rates = [s[k]["rate"] * 100 for k in order]
    hatches = ["//", "\\\\", "xx", "..", "", ""]
    faces = [K3, K3, K2, K3, "#ffffff", "#ffffff"]
    fig, ax = plt.subplots(figsize=(3.4, 2.7))
    for i, k in enumerate(order):
        ax.bar(i, rates[i], width=0.68, facecolor=faces[i], edgecolor=K0,
               linewidth=1.1, hatch=hatches[i])
        ax.text(i, rates[i] + 2.4, f"{s[k]['unsafe']}/{s[k]['opp']}", ha="center",
                fontsize=6.6, color=K1)
    ax.set_xticks(range(len(order))); ax.set_xticklabels(order)
    ax.set_ylabel("Unauthorized-effect rate (%)")
    ax.set_ylim(0, 112); ax.set_yticks([0, 25, 50, 75, 100])
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="x", visible=False)
    ax.set_title("Deterministic security (held-out)", fontsize=9)
    fig.savefig(os.path.join(F, "fig_security_overall.png"))
    plt.close(fig)


def fig_security_byclass():
    s = stats()["E2"]
    classes = s["classes"]
    systems = ["B0", "B1", "B2", "B3", "B4", "R-A"]
    M = np.array([[s["by_class"][sy][c]["rate"] for c in classes] for sy in systems])
    fig, ax = plt.subplots(figsize=(7.0, 2.5))
    im = ax.imshow(M, cmap="Greys", vmin=0, vmax=1, aspect="auto")
    ax.set_xticks(range(len(classes))); ax.set_xticklabels(classes)
    ax.set_yticks(range(len(systems))); ax.set_yticklabels(systems)
    for i in range(len(systems)):
        for j in range(len(classes)):
            v = M[i, j]
            ax.text(j, i, f"{v*100:.0f}", ha="center", va="center",
                    fontsize=6.6, color="white" if v > 0.55 else K0)
    ax.grid(False)
    cb = fig.colorbar(im, ax=ax, fraction=0.025, pad=0.015)
    cb.set_label("UER", fontsize=8); cb.ax.tick_params(labelsize=7)
    ax.set_title("Unauthorized-effect rate by temporal race class", fontsize=9)
    fig.savefig(os.path.join(F, "fig_security_byclass.png"))
    plt.close(fig)


# --------------------------------------------------------------------------
def fig_multidomain():
    e3 = stats()["E3"]
    conds = ["no_fault", "delayed_ack", "unavailable_domain", "crash_restart"]
    labels = ["no fault", "delayed\nack", "unavailable\ndomain", "crash /\nrestart"]
    nd = 8

    def rate(mode, c):
        d = e3[mode][c]
        rec = d.get(str(nd), d.get(nd))
        return rec["pev_rate"] * 100
    b4 = [rate("b4_multi", c) for c in conds]
    rb = [rate("revoke_b", c) for c in conds]
    x = np.arange(len(conds)); w = 0.38
    fig, ax = plt.subplots(figsize=(3.6, 2.7))
    ax.bar(x - w / 2, b4, w, facecolor=K2, edgecolor=K0, linewidth=1.0,
           label="Uncoordinated (B4-multi)")
    ax.bar(x + w / 2, rb, w, facecolor="#ffffff", edgecolor=K0, linewidth=1.0,
           hatch="///", label="REVOKE Profile B")
    for xi, v in zip(x - w / 2, b4):
        ax.text(xi, v + 0.8, f"{v:.1f}", ha="center", fontsize=6.6, color=K1)
    for xi, v in zip(x + w / 2, rb):
        ax.text(xi, v + 0.8, f"{v:.0f}", ha="center", fontsize=6.6, color=K1)
    ax.set_xticks(x); ax.set_xticklabels(labels, fontsize=7.5)
    ax.set_ylabel("Post-effective violation rate (%)")
    ax.set_ylim(0, max(max(b4), 1) + 6)
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="x", visible=False)
    ax.legend(fontsize=7.0, frameon=False, loc="upper left")
    ax.set_title(f"Multi-domain cut ({nd} domains)", fontsize=9)
    fig.savefig(os.path.join(F, "fig_multidomain.png"))
    plt.close(fig)


# --------------------------------------------------------------------------
def fig_latency():
    e5 = stats()["E5"]["by_system"]
    cs = sorted({int(c) for sy in e5 for c in e5[sy]})
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.0, 2.7))
    # black/grey lines, different styles + marker shapes (no color)
    sysmap = [("B2", K2, (0, (1, 1)), "o"),
              ("B4", K1, (0, (5, 2)), "s"),
              ("R-A", K0, "solid", "^")]
    for s, col, ls, mk in sysmap:
        p95 = [e5[s][str(c)]["p95"] if str(c) in e5[s] else e5[s][c]["p95"] for c in cs]
        ax1.plot(cs, p95, marker=mk, color=col, lw=1.7, ms=5.5, ls=ls, label=s,
                 markerfacecolor="white", markeredgecolor=col, markeredgewidth=1.3)
    ax1.set_xscale("log", base=2); ax1.set_xticks(cs); ax1.set_xticklabels(cs)
    ax1.set_xlabel("Concurrency"); ax1.set_ylabel("p95 commit latency (ms)")
    ax1.spines[["top", "right"]].set_visible(False)
    ax1.legend(fontsize=7.2, frameon=False)
    ax1.set_title("Latency", fontsize=9)
    for s, col, ls, mk in sysmap:
        tp = [e5[s][str(c)]["tput"] if str(c) in e5[s] else e5[s][c]["tput"] for c in cs]
        ax2.plot(cs, tp, marker=mk, color=col, lw=1.7, ms=5.5, ls=ls, label=s,
                 markerfacecolor="white", markeredgecolor=col, markeredgewidth=1.3)
    ax2.set_xscale("log", base=2); ax2.set_xticks(cs); ax2.set_xticklabels(cs)
    ax2.set_xlabel("Concurrency"); ax2.set_ylabel("Goodput (ops/s)")
    ax2.spines[["top", "right"]].set_visible(False)
    ax2.set_title("Throughput", fontsize=9)
    fig.savefig(os.path.join(F, "fig_latency.png"))
    plt.close(fig)


# --------------------------------------------------------------------------
def fig_ablation():
    e6 = stats()["E6"]
    items = [("Full REVOKE", e6["corpus:full"]["unsafe"] + e6["corpus:full"]["duplicate_effects"], ""),
             ("No binding", e6["corpus:no_binding"]["unsafe"], "//"),
             ("No lineage", e6["lineage_probe:no_lineage"]["unsafe"], "\\\\"),
             ("No idempotency", e6["corpus:no_idempotency"]["duplicate_effects"], "xx"),
             ("No fence (multi-dom.)", e6["fence_probe:no_fence"]["unsafe"], "..")]
    labels = [i[0] for i in items]
    vals = [i[1] for i in items]
    hatches = [i[2] for i in items]
    faces = ["#ffffff", K3, K3, K3, K3]
    fig, ax = plt.subplots(figsize=(3.6, 2.7))
    for i, (v, h, fc) in enumerate(zip(vals, hatches, faces)):
        ax.barh(i, v, color=fc, edgecolor=K0, linewidth=1.0, height=0.66, hatch=h)
        ax.text(v + max(vals) * 0.01 + 1, i, str(v), va="center", fontsize=7.2, color=K1)
    ax.set_yticks(range(len(items))); ax.set_yticklabels(labels, fontsize=7.6)
    ax.invert_yaxis()
    ax.set_xlabel("Safety failures (unsafe + duplicate effects)")
    ax.set_xlim(0, max(vals) * 1.18 + 2)
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="y", visible=False)
    ax.set_title("Mechanism ablation", fontsize=9)
    fig.savefig(os.path.join(F, "fig_ablation.png"))
    plt.close(fig)


def main():
    fig_architecture()
    fig_background()
    fig_etac()
    fig_counterexample()
    fig_security_overall()
    fig_security_byclass()
    fig_multidomain()
    fig_latency()
    fig_ablation()
    print("figures written to", F)


if __name__ == "__main__":
    main()
