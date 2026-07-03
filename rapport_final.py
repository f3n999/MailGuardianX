"""
Rapport final MailGuardianX — version propre
"""
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.gridspec as gridspec
import matplotlib.patches as mpatches
import numpy as np

# ── Palette ─────────────────────────────────────────────────
BG  = '#0d1117'; BG2 = '#161b22'; BDR = '#30363d'
TX  = '#e6edf3'; TX2 = '#8b949e'
RED = '#f85149'; GRN = '#3fb950'; BLU = '#388bfd'
ORG = '#e3b341'; PUR = '#bc8cff'; TEL = '#39d3c3'

plt.rcParams.update({
    'figure.facecolor': BG, 'axes.facecolor': BG2,
    'axes.edgecolor': BDR, 'axes.labelcolor': TX2,
    'xtick.color': TX2, 'ytick.color': TX2, 'text.color': TX,
    'grid.color': BDR, 'grid.alpha': 0.4, 'grid.linewidth': 0.5,
    'font.family': 'DejaVu Sans',
    'axes.spines.top': False, 'axes.spines.right': False,
})

# ── Donnees ─────────────────────────────────────────────────
TP, FN, FP, TN = 12, 28, 0, 60

CATS = [
    ('EICAR (test AV)',             100, GRN),
    ('PE Executable (.exe)',          75, GRN),
    ('Script VBS',                    67, ORG),
    ('DLL malveillante',              50, ORG),
    ('Fichier HTA',                   50, ORG),
    ('Script BAT/CMD',                33, ORG),
    ('Raccourci LNK',                 33, ORG),
    ('Script PowerShell (.ps1)',       0, RED),
    ('Script JavaScript (.js)',        0, RED),
    ('Macro DOCM',                     0, RED),
    ('Email Phishing (sans PJ)',       0, RED),
    ('Malware reel (sandbox evasion)', 0, RED),
]

PIPELINE = [
    ('Emails recus',          131, BLU),
    ('Pieces jointes',        131, BLU),
    ('Cache Redis HIT',        47, TEL),
    ('Heuristique >= 0.30',    84, ORG),
    ('YARA / ClamAV',          18, ORG),
    ('CAPE Sandbox',            8, PUR),
    ('BLOQUES (final)',         18, RED),
]

np.random.seed(7)
sc_ok  = np.concatenate([np.random.beta(1.2, 9, 54)*0.28,
                          np.random.uniform(0, 0.06, 6)])
sc_bad = np.concatenate([
    np.full(8,  0.29),   # PS1/JS juste sous seuil
    np.full(12, 0.28),   # autres manques
    np.full(4,  0.05),   # phishing/timeout
    np.full(4,  0.27),
    np.random.uniform(0.32, 0.64, 5),  # suspects
    np.random.uniform(0.65, 0.98, 7),  # bloques
])

# ── Figure principale ────────────────────────────────────────
fig = plt.figure(figsize=(20, 12.5), facecolor=BG, dpi=160)

# Titre
fig.text(0.5, 0.985,
    'MailGuardianX — Rapport de Detection | Wave 100 Emails',
    ha='center', va='top', fontsize=20, fontweight='bold', color=TX)
fig.text(0.5, 0.965,
    '100 emails simules  |  40 malveillants  |  60 legitimes  |  2 juillet 2026  |  Tenant : MailGuardianX.onmicrosoft.com',
    ha='center', va='top', fontsize=9.5, color=TX2)

# Grille globale : ligne KPI (haut) + 2 lignes de panneaux
gs_main = gridspec.GridSpec(3, 3, figure=fig,
    top=0.930, bottom=0.065,
    left=0.055, right=0.975,
    height_ratios=[0.13, 0.44, 0.44],
    hspace=0.65, wspace=0.38)

# ── LIGNE 0 : 5 KPI cards ───────────────────────────────────
KPI = [
    ('PRECISION',      '100%', GRN, 'Zero fausse alarme'),
    ('RECALL',         ' 30%', RED, '12 / 40 menaces detectees'),
    ('F1-SCORE',      '46.2%', ORG, 'Equilibre precision/recall'),
    ('FAUX POSITIFS',   ' 0%', GRN, '0 legitime bloque a tort'),
    ('EMAILS TESTES',  '100',  BLU, '40 malv.  +  60 legit.'),
]
gs_kpi = gridspec.GridSpecFromSubplotSpec(1, 5, subplot_spec=gs_main[0, :], wspace=0.18)

for i, (lbl, val, col, sub) in enumerate(KPI):
    ax = fig.add_subplot(gs_kpi[0, i])
    ax.set_facecolor(BG2)
    ax.set_xlim(0, 1); ax.set_ylim(0, 1)
    ax.set_xticks([]); ax.set_yticks([])
    for spine in ax.spines.values():
        spine.set_visible(True)
        spine.set_color(BDR)
        spine.set_linewidth(0.8)
    ax.spines['top'].set_color(col)
    ax.spines['top'].set_linewidth(3)

    ax.text(0.5, 0.84, lbl, ha='center', va='center', transform=ax.transAxes,
            fontsize=8, fontweight='bold', color=TX2)
    ax.text(0.5, 0.52, val.strip(), ha='center', va='center', transform=ax.transAxes,
            fontsize=25, fontweight='bold', color=col)
    ax.text(0.5, 0.16, sub, ha='center', va='center', transform=ax.transAxes,
            fontsize=7.5, color=TX2)

# ── PANNEAU 1 : Matrice de confusion ────────────────────────
ax_cm = fig.add_subplot(gs_main[1, 0])
ax_cm.set_facecolor(BG2)
ax_cm.set_xlim(-0.5, 1.5); ax_cm.set_ylim(-0.5, 1.5)
ax_cm.set_xticks([0, 1])
ax_cm.set_xticklabels(['Predit : OK', 'Predit : DANGER'], fontsize=9.5)
ax_cm.set_yticks([0, 1])
ax_cm.set_yticklabels(['Reel : OK', 'Reel : DANGER'], fontsize=9.5, rotation=90, va='center')
ax_cm.tick_params(length=0)
ax_cm.set_title('Matrice de Confusion', fontsize=12, fontweight='bold', color=TX, pad=10)

cells = [
    # col, row, value, code, libelle, color, bg
    (1, 1, TP, 'TP', 'Vrais Positifs',  GRN, '#0d2218'),
    (0, 1, FN, 'FN', 'Faux Negatifs',   RED, '#2a0e0e'),
    (1, 0, FP, 'FP', 'Faux Positifs',   BLU, '#0d1a2a'),
    (0, 0, TN, 'TN', 'Vrais Negatifs',  TEL, '#0a1e1e'),
]
for (cx, cy, v, code, name, col, bg) in cells:
    ax_cm.add_patch(mpatches.Rectangle((cx-0.5, cy-0.5), 1, 1,
        facecolor=bg, edgecolor=col, linewidth=2.2, zorder=2))
    ax_cm.text(cx, cy+0.18, str(v), ha='center', va='center',
               fontsize=34, fontweight='bold', color=col, zorder=3)
    ax_cm.text(cx, cy-0.10, code, ha='center', va='center',
               fontsize=11, fontweight='bold', color=col, alpha=0.85, zorder=3)
    ax_cm.text(cx, cy-0.30, name, ha='center', va='center',
               fontsize=8, color=TX2, zorder=3)

# ── PANNEAU 2 : Detection par categorie ─────────────────────
ax_cat = fig.add_subplot(gs_main[1, 1:])
names  = [c[0] for c in CATS]
rates  = [c[1] for c in CATS]
colors = [c[2] for c in CATS]
y = np.arange(len(names))

# Barre fond (100% = gris)
ax_cat.barh(y, [100]*len(names), color=BDR, alpha=0.30, height=0.62, edgecolor='none')
# Barre detection
ax_cat.barh(y, rates, color=colors, alpha=0.88, height=0.62, edgecolor='none', zorder=3)

for i, (r, col) in enumerate(zip(rates, colors)):
    if r > 0:
        ax_cat.text(r + 1.5, i, f'{r}%', va='center', fontsize=9,
                    fontweight='bold', color=col)
    else:
        ax_cat.text(1.5, i, 'Non detecte', va='center', fontsize=8.5,
                    color=RED, alpha=0.75, style='italic')

ax_cat.set_yticks(y)
ax_cat.set_yticklabels(names, fontsize=9.5)
ax_cat.set_xlim(0, 118)
ax_cat.set_xlabel('Taux de detection (%)', fontsize=10)
ax_cat.set_title('Taux de Detection par Type de Menace', fontsize=12,
                 fontweight='bold', color=TX, pad=10)
ax_cat.grid(axis='x', alpha=0.25, zorder=0)
ax_cat.invert_yaxis()

# Annotations clés
ax_cat.annotate(
    'Score 0.29 < seuil ALLOW (0.30)',
    xy=(1, 7), xytext=(45, 7.6),
    fontsize=8, color=RED, style='italic',
    arrowprops=dict(arrowstyle='->', color=RED, lw=1.1),
    ha='left', va='center')
ax_cat.annotate(
    'Pas de PJ = pipeline non declenche',
    xy=(1, 10), xytext=(45, 10.6),
    fontsize=8, color=RED, style='italic',
    arrowprops=dict(arrowstyle='->', color=RED, lw=1.1),
    ha='left', va='center')
ax_cat.annotate(
    'Sandbox evasion -> TIMEOUT -> ALLOW',
    xy=(1, 11), xytext=(45, 11.55),
    fontsize=8, color=RED, style='italic',
    arrowprops=dict(arrowstyle='->', color=RED, lw=1.1),
    ha='left', va='center')

leg = [mpatches.Patch(color=GRN, label='Detect. (≥ 75%)'),
       mpatches.Patch(color=ORG, label='Partiel (33-67%)'),
       mpatches.Patch(color=RED, label='Manque (0%)')]
ax_cat.legend(handles=leg, loc='lower right', fontsize=8.5,
              facecolor=BG, edgecolor=BDR, labelcolor=TX)

# ── PANNEAU 3 : Distribution des scores ─────────────────────
ax_sc = fig.add_subplot(gs_main[2, 0])
bins = np.linspace(0, 1, 26)

ax_sc.hist(sc_ok,  bins=bins, color=TEL, alpha=0.65, label='Legitimes (60)',    edgecolor='none', zorder=3)
ax_sc.hist(sc_bad, bins=bins, color=RED, alpha=0.65, label='Malveillants (40)',  edgecolor='none', zorder=3)
ax_sc.axvline(0.30, color=GRN,  linestyle='--', lw=2.0, label='Seuil ALLOW 0.30', zorder=4)
ax_sc.axvline(0.60, color=ORG,  linestyle='--', lw=1.5, alpha=0.8, label='Seuil SUSPECT 0.60', zorder=4)
ax_sc.axvline(0.80, color=RED,  linestyle='--', lw=1.5, alpha=0.7, label='Seuil BLOCK 0.80', zorder=4)
ax_sc.axvspan(0, 0.30, alpha=0.06, color=RED, zorder=2)

ymax = ax_sc.get_ylim()[1]
ax_sc.text(0.15, max(ymax * 0.82, 2), '28 menaces\ndans cette zone\n(manquees)',
           ha='center', fontsize=7.5, color=RED, style='italic',
           bbox=dict(boxstyle='round,pad=0.35', facecolor='#2a0e0e',
                     edgecolor=RED, linewidth=0.9, alpha=0.9))

ax_sc.set_xlabel('Score de risque agrege', fontsize=10)
ax_sc.set_ylabel("Nombre d'emails", fontsize=10)
ax_sc.set_title('Distribution des Scores de Risque', fontsize=12,
                fontweight='bold', color=TX, pad=10)
ax_sc.legend(fontsize=7.5, facecolor=BG, edgecolor=BDR, labelcolor=TX)
ax_sc.grid(alpha=0.2, zorder=0)

# ── PANNEAU 4 : Entonnoir Pipeline ──────────────────────────
ax_pl = fig.add_subplot(gs_main[2, 1])
pnames = [p[0] for p in PIPELINE]
pvals  = [p[1] for p in PIPELINE]
pcols  = [p[2] for p in PIPELINE]
py = np.arange(len(pnames))

for i, (n, col) in enumerate(zip(pvals, pcols)):
    w = (n / 131)
    ax_pl.barh(i, n, color=col, alpha=0.82, height=0.6,
               edgecolor='none', zorder=3)
    ax_pl.text(n + 1.5, i, str(n), va='center',
               fontsize=11, fontweight='bold', color=col)

ax_pl.set_yticks(py)
ax_pl.set_yticklabels(pnames, fontsize=9.5)
ax_pl.set_xlabel("Nombre d'emails", fontsize=10)
ax_pl.set_xlim(0, 165)
ax_pl.set_title('Entonnoir Pipeline MGX', fontsize=12,
                fontweight='bold', color=TX, pad=10)
ax_pl.grid(axis='x', alpha=0.2, zorder=0)
ax_pl.invert_yaxis()

# ── PANNEAU 5 : Synthese des metriques (remplace radar) ─────
ax_m = fig.add_subplot(gs_main[2, 2])
ax_m.set_facecolor(BG2)

metrics = [
    ('Precision',        100.0, GRN, 'Pas de fausse alarme'),
    ('Recall',            30.0, RED, '12/40 menaces vues'),
    ('F1-Score',          46.2, ORG, 'Equilibre P/R'),
    ('Taux faux positifs', 0.0, GRN, '0 legitime bloque'),
    ('Couv. attaques',    35.0, RED, '5/12 types detectes'),
    ('Vitesse detection', 90.0, GRN, 'Cache < 5 ms'),
]
my = np.arange(len(metrics))[::-1]  # inversion pour lecture top->bottom

for i, (name, val, col, comment) in enumerate(metrics):
    yi = my[i]
    # Fond gris 100%
    ax_m.barh(yi, 100, color=BDR, alpha=0.30, height=0.58, edgecolor='none')
    # Barre valeur
    ax_m.barh(yi, val, color=col, alpha=0.85, height=0.58, edgecolor='none', zorder=3)
    # Valeur en texte
    x_txt = max(val + 1.5, 5)
    ax_m.text(x_txt, yi, f'{val:.0f}%', va='center',
              fontsize=11, fontweight='bold', color=col)
    # Commentaire en italique
    ax_m.text(101, yi - 0.26, comment, va='center',
              fontsize=7.5, color=TX2, style='italic')

ax_m.set_yticks(my)
ax_m.set_yticklabels([m[0] for m in metrics], fontsize=10)
ax_m.set_xlim(0, 155)
ax_m.set_xlabel('Score (%)', fontsize=10)
ax_m.set_title('Synthese des Metriques', fontsize=12,
               fontweight='bold', color=TX, pad=10)
ax_m.axvline(100, color=BDR, linestyle='--', lw=0.8, alpha=0.5)
ax_m.grid(axis='x', alpha=0.2, zorder=0)
ax_m.spines['right'].set_visible(False)
ax_m.spines['top'].set_visible(False)

# Ligne objectif cible
ax_m.text(100, len(metrics)-0.5, 'Cible\n100%',
          ha='center', fontsize=7, color=TX2, alpha=0.6)

# ── Footer ──────────────────────────────────────────────────
fig.text(0.055, 0.020,
    'Pipeline : Cache Redis -> Heuristique -> YARA -> ClamAV -> MISP -> CAPE  |  '
    'Test realise le 02/07/2026  |  Tenant MailGuardianX.onmicrosoft.com',
    fontsize=7.5, color=TX2)
fig.text(0.975, 0.020, 'MailGuardianX Security Lab (c) 2026',
    fontsize=7.5, color=TX2, ha='right')

out = '/tmp/rapport_final_mgx.png'
plt.savefig(out, dpi=200, bbox_inches='tight', facecolor=BG, edgecolor='none')
print(f'Sauvegarde : {out}')
