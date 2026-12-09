<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/vint-logo-white.png">
    <img src="assets/vint-logo.png" alt="Vint" width="260">
  </picture>
</p>

<p align="center"><b>L'assistant réseau et sécurité de <a href="https://github.com/NycolazSec/tcpcat">tcpcat</a>.</b><br>
Un petit modèle de langage entraîné de zéro, qui réfléchit avant de répondre<br>et vérifie les données précises avec ses outils plutôt que de les inventer.</p>

---

## Installation

Vint est un module **optionnel** de tcpcat : tcpcat fonctionne sans lui, et
Vint s'installe à part.

```bash
pipx install git+https://github.com/NycolazSec/vint
```

Sur un Mac Apple Silicon, ajoutez MLX pour des réponses plus rapides :

```bash
pipx install "vint[mlx] @ git+https://github.com/NycolazSec/vint"
```

Au premier lancement, Vint télécharge ses poids (environ 90 Mo) dans
`~/.cache/vint`. Il fonctionne ensuite hors ligne : rien de ce que vous lui
demandez ne quitte votre machine.

## Utilisation

```bash
vint                                  # conversation
vint "Qu'est-ce qui tourne sur le port 6379 ?"
vint --hide-think "Combien d'hôtes dans un /26 ?"
```

Dans une conversation, `/reset` efface l'historique et Ctrl-D quitte. La
réflexion de Vint s'affiche en gris, ses appels d'outils en bleu.

## Ses outils

| Outil | Ce qu'il donne | Source |
|---|---|---|
| `port(n)`, `port_udp(n)` | le service d'un port, son exposition et son risque | dictionnaire de tcpcat, registre IANA |
| `service("nom")` | la fiche d'un service : rôle, risque, comment le protéger | dictionnaire de tcpcat |
| `banniere("…", port)` | ce qui répond derrière une bannière | analyseur de tcpcat (`tcpcat ai identify`) |
| `reseau("cidr")` | masque, broadcast, plage d'hôtes, type d'adresse | calcul exact |
| `rfc(n)`, `cherche_rfc("…")` | titre, statut, remplacement et résumé d'une RFC | index officiel du RFC Editor |

L'identification de bannières utilise la commande `tcpcat` si elle est
installée ; sans elle, Vint le dit au lieu de deviner.

## Comment il fonctionne

- **Architecture** : un transformer décodeur, la même famille que les grands
  assistants (RMSNorm, positions rotatives, attention à têtes groupées,
  SwiGLU), à une toute autre échelle : 46 millions de paramètres, 1024 tokens
  de contexte.
- **Lectures** : toutes les RFC de l'IETF, des articles de Wikipédia sur les
  réseaux, la sécurité et les systèmes (en français et en anglais) avec du
  français général, la documentation et le dictionnaire de services de tcpcat.
- **Conversation** : il a ensuite appris à converser en français, à écrire
  sa réflexion avant de répondre et à appeler ses outils. Tous les résultats
  d'outils de ses exemples viennent de vrais appels.
- **Deux moteurs** : MLX sur les Mac Apple Silicon, NumPy partout ailleurs
  (Linux, Windows, Mac Intel). Les deux calculent exactement la même chose.

Tout l'entraînement se refait avec les scripts de [`training/`](training/).

## Limites

Vint compte des milliers de fois moins de paramètres qu'un grand assistant.
Il connaît le vocabulaire et les notions du réseau, et ses outils lui donnent
des réponses exactes sur les ports, les services, les sous-réseaux et les
RFC ; en dehors, il peut se tromper avec aplomb. Vérifiez toute information
importante à la source avant d'agir sur un serveur.

## Son nom

Vint rend hommage à **Vint Cerf**, qui a conçu TCP/IP avec Bob Kahn. Sans
TCP, pas de tcpcat.

## Licence

Code et poids sous [AGPL-3.0](LICENSE), comme tcpcat. Données d'entraînement :
les RFC (IETF Trust), Wikipédia (CC BY-SA 4.0) et la documentation de tcpcat.
