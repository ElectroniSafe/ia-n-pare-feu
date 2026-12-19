dns {
  nameserver = ["127.0.0.1:53"];
  timeout = 2s;
  retransmits = 2;
}
# audit COU-9 (constat non confirmé au banc, corrigé par prudence) : task_timeout (8 s par défaut) était PLUS COURT
# que le délai de l'antivirus (30 s, antivirus.conf) : une analyse ClamAV lente pouvait être coupée et le message
# rendu sans verdict antivirus. 45 s > 30 s + marge (Postfix attend le milter bien plus longtemps : 300 s par défaut).
# soft_reject_on_timeout : si une analyse dépasse quand même le délai -> refus TEMPORAIRE (l'expéditeur réessaie),
# jamais « accepté sans analyse ». Options présentes en 3.8.1 et en 4.x (src/libserver/cfg_rcl.cxx).
task_timeout = 45s;
# 10/12/2026 (passage 10, COU-4) : par défaut Rspamd tient pour « locales » toutes les plages privées (10/8, 172.16/12,
# 192.168/16, fd00::/8…) et n'y applique pas DMARC : un faux PDG envoyé depuis le LAN, ou depuis Internet derrière un
# routeur qui fait du SNAT, passait sans contrôle (250 au banc depuis 10.99.0.1, refusé 5.7.1 depuis 2001:db8:99::1).
# Locales = boucle locale + serveurs d'envoi DÉCLARÉS par l'administrateur (MAIL_SERVEURS_ENVOI, carte écrite par
# install.sh). DMARC et SPF s'appliquent à tout le reste du courrier reçu sur le port 25, adresse privée comprise.
# La passerelle n'a ni soumission (587) ni authentification : aucun client du LAN n'envoie par elle.
local_addrs = "/etc/rspamd/local.d/ianpf-adresses-locales.map";
soft_reject_on_timeout = true;
