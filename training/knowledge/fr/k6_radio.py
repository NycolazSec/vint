"""Radio links: free-space loss, Fresnel zone, link budget and fade margin (French training data).

Every number below was computed, not copied: FSPL(dB) = 20 log10(d km) + 20 log10(f GHz) + 92.45;
first Fresnel zone at mid-path r = 8.66 sqrt(D km / f GHz) m; earth bulge d1 d2 / (12.74 k) m, k = 4/3.
"""

K = [
{"q": ["Comment calculer le bilan d'une liaison radio point à point ?",
       "Comment calculer l'atténuation en espace libre, la zone de Fresnel et la marge de fade sur un lien point à point en 5 GHz ?",
       "Comment calculer l'atténuation en espace libre ?",
       "formule FSPL",
       "c'est quoi la marge de fade ?",
       "Comment calculer la marge d'évanouissement d'un lien radio ?",
       "bilan de liaison wifi 5 GHz sur 10 km",
       "Mon lien radio point à point en 5 GHz décroche, comment vérifier qu'il est bien dimensionné ?",
       "Quelle puissance je reçois au bout d'un lien radio de 10 km ?",
       "how do I compute a point-to-point radio link budget?"],
 "think": "Trois calculs. Atténuation en espace libre : 20 log10(d en km) + 20 log10(f en GHz) + 92,45. Bilan : puissance reçue = PIRE + gain de l'antenne de réception − atténuation − pertes. Marge = puissance reçue − sensibilité du récepteur, viser 10 à 20 dB. Exemple sur 10 km à 5 GHz.",
 "a": "Un lien radio point à point se dimensionne en trois calculs. Exemple : 10 km à 5 GHz.\n"
      "1. L'atténuation en espace libre (FSPL), avec d en km et f en GHz :\n"
      "```\n"
      "FSPL (dB) = 20 log10(d) + 20 log10(f) + 92,45\n"
      "          = 20 + 13,98 + 92,45 = 126,4 dB\n"
      "```\n"
      "Doubler la distance ajoute 6 dB. Passer de 5 à 5,6 GHz ajoute environ 1 dB.\n"
      "2. Le bilan de liaison, en dBm et en dB :\n"
      "```\n"
      "puissance reçue = PIRE + gain antenne réception − FSPL − pertes\n"
      "                = 30 + 23 − 126,4 − 1 = −74,4 dBm\n"
      "```\n"
      "La PIRE est la puissance de l'émetteur plus le gain de son antenne, moins ses pertes de câble. En Europe, la bande 5470–5725 MHz est limitée à 1 W de PIRE (30 dBm), avec DFS et TPC obligatoires : avec une antenne de 23 dBi, l'émetteur ne doit donc pas dépasser 7 dBm.\n"
      "3. La marge d'évanouissement (fade margin) : puissance reçue moins sensibilité du récepteur, lue dans la fiche technique pour la modulation visée. Si la sensibilité vaut −85 dBm : −74,4 − (−85) = 10,6 dB. Visez 10 à 20 dB : en dessous, le lien décroche dès que la propagation varie (trajets multiples au-dessus de l'eau ou d'un terrain plat, antennes qui bougent au vent). Sous 10 GHz, la pluie est négligeable.\n"
      "Enfin, la ligne droite entre les antennes ne suffit pas : il faut aussi dégager la zone de Fresnel. Si la marge est trop faible, montez en gain d'antenne ou baissez la modulation : la sensibilité s'améliore, au prix du débit."},

{"q": ["C'est quoi la zone de Fresnel ?",
       "Comment calculer la zone de Fresnel ?",
       "Quelle hauteur pour mes antennes sur un lien radio de 10 km ?",
       "J'ai la vue directe entre mes deux antennes mais le lien est mauvais, pourquoi ?",
       "dégagement de Fresnel 60 %",
       "c'est quoi le renflement terrestre sur un lien radio ?",
       "what is the Fresnel zone?"],
 "think": "La première zone de Fresnel est un ellipsoïde autour de la ligne directe. Rayon au milieu : 8,66 racine(D en km / f en GHz) mètres. Garder 60 % dégagés, plus le renflement terrestre d1 d2 / 17 avec k = 4/3. Exemple 10 km à 5 GHz.",
 "a": "La première zone de Fresnel est un volume en forme de ballon de rugby autour de la ligne droite entre les deux antennes. Une partie de l'énergie passe par là : un obstacle dans cette zone (arbres, toits, relief) affaiblit le signal même quand les antennes se voient.\n"
      "Son rayon, en mètres, avec d1 et d2 les distances en km jusqu'à chaque antenne, D = d1 + d2 et f en GHz :\n"
      "```\n"
      "r = 17,32 × racine(d1 × d2 / (f × D))\n"
      "au milieu du lien : r = 8,66 × racine(D / f)\n"
      "```\n"
      "Sur 10 km à 5 GHz : r = 8,66 × racine(2) = 12,2 m au milieu. Il faut garder au moins 60 % de ce rayon libre d'obstacles, soit 7,3 m.\n"
      "Sur un long lien, la courbure de la Terre s'ajoute. Avec le coefficient habituel k = 4/3, le renflement vaut d1 × d2 / 17 mètres : 5 × 5 / 17 = 1,5 m au milieu d'un lien de 10 km.\n"
      "Sur un terrain plat, la ligne droite doit donc passer au moins 7,3 + 1,5 = 8,8 m au-dessus du sol au milieu du lien, plus la hauteur des obstacles (arbres, toits). À 20 km, le rayon monte à 17,3 m et le renflement à 5,9 m : la hauteur des mâts devient le premier problème."},
]
