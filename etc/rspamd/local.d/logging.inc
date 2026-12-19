# IA-N Pare-feu (audit COU-23, minimisation RGPD) : au niveau « info » de l'éditeur, Rspamd écrit une ligne par
# message (rspamd_task_write_log : expéditeur, identifiant du message, domaines des destinataires), y compris pour
# chaque message des boîtes surveillées par le nettoyeur. Niveau « warning » : seules les erreurs et avertissements
# du service restent ; les refus de la passerelle restent visibles côté Postfix (journal système). Pour un diagnostic
# ponctuel : passer à « info » le temps de l'essai, puis revenir ici. Lu par Rspamd 3.8 et 4.x
# (section logging de rspamd.conf, inclusion de local.d/logging.inc).
level = "warning";
