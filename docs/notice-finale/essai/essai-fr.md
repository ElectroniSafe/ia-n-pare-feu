---
titre: Notice d'installation et d'utilisation
sous_titre: Essai de mise en page — texte bouche-trou, ne pas diffuser. Pour le gérant d'une petite entreprise ou l'installateur, sans connaissance en réseau.
version: Essai de gabarit (version 0.4.0)
date: 8 décembre 2026
langue: fr
capture_dpr: 2
pied: IA-N Pare-feu · Notice (essai de mise en page)
schema_couverture: schemas/pont-avant-apres.svg
---

# Ce qu'il faut acheter

Ce chapitre est un texte bouche-trou. Il sert à vérifier les coupures de page, les titres, les tableaux, les encadrés et les captures. Le contenu réel sera écrit après l'audit, d'après le produit validé.

## Le pare-feu

N'importe quel PC x86-64 qui tourne sans ramer convient. Le texte qui suit occupe la place d'une vraie explication : il décrit le processeur, la mémoire et les ports réseau, puis donne trois exemples de machines. Chaque phrase est assez longue pour former des paragraphes de plusieurs lignes, ce qui permet de voir si les lignes veuves et orphelines sont bien évitées en bas et en haut des pages.

Un deuxième paragraphe bouche-trou suit. Il parle d'un mini-PC à deux ports, d'un PC de bureau recyclé avec une carte quatre ports, et d'un serveur à huit ports. Il rappelle que seuls comptent les cœurs, la mémoire et les ports, et qu'aucun modèle n'est imposé. Il se termine par une phrase de transition vers le tableau.

| Profil | Ports | Débit Internet | Exemple de machine |
|---|---|---|---|
| Petit bureau | 2 | 100 à 300 Mb/s | mini-PC Core i3 ou i5 à 2 ports 2,5 G |
| PME | 4 | 1 Gb/s | PC de bureau recyclé + carte réseau 4 ports |
| Plus gros | 8 | 2,5 à 10 Gb/s | serveur 1U à 8 ports |

> [!ASTUCE] Un vieux PC de bureau fait très bien l'affaire : ajoutez-lui une carte réseau à quatre ports. Ce texte bouche-trou vérifie qu'un encadré « Astuce » reste entier sur une page.

## Le disque de sauvegarde

Texte bouche-trou sur le disque dédié aux sauvegardes intouchables. Il explique qu'un disque séparé est conseillé, qu'il sera effacé à la préparation, et qu'il doit être assez grand pour plusieurs semaines d'instantanés. La phrase est volontairement longue pour remplir la ligne et la suivante.

- Un disque interne SATA ou NVMe, ou un disque USB 3 branché en permanence.
- Une taille au moins égale à deux fois les données à protéger.
- Aucune donnée à garder dessus : il sera entièrement effacé.
- Une étiquette collée sur le disque, avec la date de mise en service.

## À prévoir aussi

Texte bouche-trou : un câble réseau par port utilisé, un écran et un clavier pour l'installation, une clé USB de 8 Go pour Ubuntu Server, et une demi-heure sans coupure du réseau le jour du branchement. Ce paragraphe sert à remplir la fin du chapitre.

# Brancher le pare-feu

## Le mode pont, conseillé

Le pare-feu se place entre la box Internet et le réseau, comme un câble intelligent. Le schéma ci-dessous montre le réseau avant et après la pose :

![Avant et après la pose : tout le trafic passe par le pare-feu, sans changer aucune adresse.](schemas/pont-avant-apres.svg)

Texte bouche-trou après le schéma. Il décrit les quatre ports du pare-feu : Internet, PC, caméras et serveurs. Il précise que les ports trois et quatre sont facultatifs, et que sans eux tout reste sur le port deux. Il précise aussi que rien n'est à régler sur les PC ni sur les caméras.

> [!ATTENTION] Ne reliez jamais entre eux deux switchs branchés sur deux ports différents du pare-feu : cela ferait une boucle et le réseau serait saturé. Ce texte vérifie l'encadré « Attention ».

## Le mode routeur

Texte bouche-trou sur le mode routeur. En mode routeur, chaque port porte un réseau séparé, avec ses propres adresses. C'est plus complet, mais plus délicat à poser. Le texte continue sur plusieurs lignes pour tester la justification, la césure et l'espacement entre les paragraphes de la page.

Un deuxième paragraphe bouche-trou explique quand choisir ce mode : réseau neuf, plusieurs zones, ou remplacement d'un ancien routeur. Il renvoie au chapitre des interfaces et zones, et rappelle que le retour automatique protège contre une erreur de réglage.

# Premier démarrage

## Ouvrir l'interface

Depuis un PC du réseau local, ouvrez l'adresse du pare-feu dans le navigateur. Le navigateur prévient que le certificat est inconnu : c'est normal. Comparez l'empreinte affichée par le navigateur avec celle affichée par l'écran de la machine du pare-feu.

## Saisir le code de mise en service

La première page demande la langue et le code de mise en service à usage unique. Le code s'affiche à la fin de l'installation et sur l'écran de la machine du pare-feu :

![Étape 1 de l'assistant : langue et code de mise en service.](captures-1024/fr/01-mise-en-service-code.png){: .moyenne }

Texte bouche-trou après la capture. Il explique que le code compte douze caractères, qu'il est effacé après la mise en service, et qu'en cas d'erreur il suffit de le retaper. Il annonce l'étape suivante : le choix du mot de passe, puis la double authentification.

> [!ASTUCE] Notez le code sur papier avant de quitter l'écran de l'installation. Ce texte vérifie un encadré placé après une capture.

## Lire le tableau de bord

Le tableau de bord résume l'état du réseau par un feu tricolore. Il montre les dernières alertes, les machines isolées et l'état des sauvegardes :

![Tableau de bord : actions automatiques, compteurs des dernières 24 heures et machine isolée.](captures-1024/fr/06-tableau-de-bord.png){: .pleine }

Texte bouche-trou après le tableau de bord. Vert : rien à faire. Orange : des choses inhabituelles ont été vues, sans rien couper. Rouge : quelque chose a été bloqué ou isolé dans les dernières vingt-quatre heures. Ce paragraphe vérifie la reprise du texte après une grande capture.

### Le feu en détail

Texte bouche-trou de sous-section. Le feu passe à l'orange dès qu'une alerte importante arrive, et au rouge pour un isolement ou un blocage critique. Il revient au vert tout seul après vingt-quatre heures sans nouvel événement, ou dès que l'administrateur a lu les événements.

# Sauvegardes et restauration

## Préparer le disque

Texte bouche-trou : le disque est préparé une seule fois, avec une commande qui demande confirmation avant d'effacer.

```
sudo /opt/ianpf/bin/ianpf-sauvegardes preparer /dev/disk/by-id/ata-EXEMPLE
```

## Suivre les sauvegardes

La page Sauvegardes montre l’adresse du partage, la place utilisée et le dernier instantané :

![Page Sauvegardes : adresse du partage, place utilisée, nombre d’instantanés et dernier instantané.](captures-1024/fr/20-sauvegardes.png){: .pleine }

Texte bouche-trou : restauration par les « Versions précédentes » de Windows, ou d’un dossier entier depuis l’interface.

## Restaurer un fichier

1. Ouvrez le partage de sauvegarde depuis l'Explorateur Windows.
2. Faites un clic droit sur le dossier, puis choisissez « Restaurer les versions précédentes ».
3. Choisissez la date voulue dans la liste des instantanés.
4. Copiez le fichier vers son emplacement d'origine, puis vérifiez qu'il s'ouvre.

> [!ATTENTION] Une restauration complète remplace le contenu actuel du dossier. Faites-la hors des heures de travail.
