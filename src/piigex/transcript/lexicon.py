from __future__ import annotations

import unicodedata
from collections.abc import Iterable
from functools import lru_cache


def _words(text: str) -> frozenset[str]:
    return frozenset(text.split())


_FOLD_EXTRA = str.maketrans(
    {
        "ß": "ss",
        "ẞ": "SS",
        "Ł": "L",
        "ł": "l",
        "Ø": "O",
        "ø": "o",
        "Æ": "AE",
        "æ": "ae",
        "Œ": "OE",
        "œ": "oe",
        "Đ": "D",
        "đ": "d",
        "Þ": "TH",
        "þ": "th",
        "ı": "i",
    }
)
_GERMAN = str.maketrans({"ä": "ae", "ö": "oe", "ü": "ue", "Ä": "Ae", "Ö": "Oe", "Ü": "Ue"})


def fold(text: str) -> str:
    if text.isascii():
        return text
    decomposed = unicodedata.normalize("NFKD", text.translate(_FOLD_EXTRA))
    return "".join(c for c in decomposed if not unicodedata.combining(c))


def fold_german(text: str) -> str:
    return fold(unicodedata.normalize("NFC", text).translate(_GERMAN))


@lru_cache(maxsize=65536)
def key(text: str) -> str:
    return fold(text).casefold()


EN_WORDS = _words(
    """
    a able about above absolutely accept access according account across act action actual
    actually add added address advance after again against age ago agree ahead air all allow
    allowed almost alone along already alright also alternative although always am among amount
    an and another answer any anybody anyone anything anyway anywhere appear apply approach
    appropriate are area argument around as ask asked assume at attempt attention automatically
    available avoid aware away back bad base based basic basically be beautiful became because
    become been before began begin behavior behind being believe below benefit best better between
    beyond big bigger bit black blue body book both bottom box break bring broken brown bug busy
    but buy by call called came can cannot car care careful carry case catch caught cause center
    certain certainly chance change changed changes character cheap check child children choose
    city class clean clear clearly clever close closed code cold color column come comment common
    company complete completely complex concern confirm confused connect consider contain content
    context continue control cool copy core correct cost could country couple course cover crash
    create created critical current currently custom cut dark data date day days dead deal dear
    debug decent decide decision deep default define delete depend describe description design
    detail details develop development did difference different difficult direct direction disable
    display do document does doing done door double doubt down draw drive drop due during each
    early easily easy edge edit effect eight either eleven else empty enable end english enough
    entire entry environment equal error especially even event ever every everything exact exactly
    example except excellent exist exit expect expected experience explain extra eye face fact fail
    failed failing fair fall false family far fast faster feature features feedback feel few field
    fifty figure file fill final finally find fine first five fix flag flow focus follow following
    food for force form format forward found four free fresh friend from front full fun function
    further future game gave general generally get gets getting give given glad go goal goes going
    gone good got grant great green group grow guess had half hand handle hang happen happened
    happy hard has hate have having he head hear heard heavy hello help her here hey hi hidden hide
    high him his history hit hold home honest hour hours house how however huge hundred idea if
    image imagine impact important improve in include including inline input inside install instead
    interesting internal into invalid is issue it item its itself job just keep kept key kill kind
    know knowledge known language large larger last late later latest launch layer lead learn least
    leave left length less let letter level life light like likely limit line link list little live
    load local location logic long longer look looking lose lot love low lower machine made main
    major make makes making man manage manual many match matter maximum maybe me mean means meant
    memory message method middle might mind mine minimum minor minute miss missing mistake mode
    modern moment money month more morning most mostly move much must my myself name native natural
    nearly necessary need needed needs network never new next nice night nine no none normal nor
    not note nothing notice now number of off often oh ok okay old on once one online only open
    option optional or order original other others otherwise our out output outside over overall
    own page part pass passed past path pattern pay people perfect perform perhaps period person
    pick piece place plain plan play please point popular position positive possible post power
    prefer present pretty previous price print private probably problem process proper properly
    provide public pull purpose push put quality query question quick quickly quite random range
    rate rather reach read reading ready real really reason recent record red reduce refer regular
    related release remain remember remove replace report request require required reset resource
    response rest result return review right risk role room root rule run running safe said same
    sample save saw say says scope screen search second section secure security see seem seems
    seen select self send sense separate serious serve service set seven several shall share she
    shift short should show shown side sign similar simple simply since single six size slightly
    slow small smaller so solid solution solve some someone something sometimes soon sorry sort
    sound source space special specific speed split square stable stack standard start started
    state status step stick still stop store story strange string strong structure stuff style
    such support suppose sure switch system table take taken talk target task team tell ten term
    test text than thank thanks that the their them then there these they thing things think third
    this those though thought thousand three through throw time tiny title to today together told
    tomorrow too took tool top total toward track trouble true trust truth try trying turn twenty
    two type under understand unknown unless until up update upon upper urgent us use used useful
    useless user using usually valid value various version very view wait walk want wanted warning
    was watch water way we week well went were what whatever when where whether which while white
    who whole why wide will wish with within without wonder word words work working world worry
    worse worst would write wrong wrote yeah year years yes yesterday yet you young your yours
    zero against agreed already answered anymore april arrive asking basis became bring brought
    build built cannot certain changed checked choice clicked close coming completed contains
    copied correctly couldn created daily decided deleted described didn doesn don done during
    easier else enabled ended entered everyone everywhere exists explained failed feels fine fixed
    folks found front gets given goes great happens having helped helps here hours instead isn
    itself kept knows later least lets lines little looks lost makes means mentioned might moved
    needs nobody noticed often ones opened outside parts perfectly pieces planned plus points
    pretty problems quite reached reads really removed runs saying seemed sees sent shows simply
    sounds started starts stays steps still stuck sure taking tells thanks thinks tried tries uses
    wants wasn ways weird went whenever won works wouldn writing yours park
    """
)

ES_WORDS = _words(
    """
    a abajo abrir acceso acuerdo además ahí ahora al algo alguien algún alguna algunas alguno
    algunos allí alto antes año años aquí archivo archivos arriba así aunque ayuda ayudar azul
    bajo bastante base bien blanco buena buenas bueno buenos buscar cada cambiar cambio cambios
    campo carpeta casa casi caso cierto cinco ciudad clave claro código comando como cómo
    compartir con configuración contra copia correo corto cosa cosas creo crear cual cuál cuando
    cuándo cuanto cuatro cuenta dato datos de debajo debe deben deber decir dejar del demás dentro
    desde después día días dice dicho diez donde dónde dos durante ejemplo el él ella ellas ellos
    empezar en encima encontrar entonces entrada entre enviar equipo era eran eres error errores es
    esa esas ese eso esos espera esperar esta está estaba estado estamos están estar estas este
    esto estos estoy exacto favor fecha feliz final forma fue fueron funciona funcionar función
    gente gracias gran grande grupo guardar había hace hacer hacia hago hasta hay hecho hola hombre
    hora hoy hubo idea igual incluso información instalar ir la largo las lado le lento les línea
    lista listo llamar llegar lo los luego lugar mal mañana más me mejor menos mensaje mi mí
    mientras mío mis mismo modo momento mostrar mucho muchos mujer mundo muy nada nadie negro ni
    ningún ninguna niño no nombre nos nosotros nota nuestra nuestro nueva nuevo número nunca o
    objeto otra otras otro otros página país palabra pantalla para parece parte pasar paso pequeño
    pero perfecto persona poco poder podemos podría poner por porque posible pregunta primer
    primera primero problema programa programador pronto proyecto prueba pruebas pues puede pueden
    puedo punto que qué quedar querer quien quién quiero rápido razón respuesta resultado rojo sabe
    saber salida se sea según seguir seguro semana ser será sería servidor si sí siempre sido
    siguiente sin sino sistema sobre solo sólo solución somos son soy su sus tabla tal también tan
    tanto tarde tarea te tener tenemos tengo texto tiempo tiene tienen tipo toda todas todo todos
    trabajar trabajo tres tu tú tus un una unas uno unos usar uso usted ustedes usuario va vale
    valor vamos van veces ver verdad verde versión vez vida viejo ventana y ya yo zona hola adiós
    ayer bonito difícil fácil importante necesito tengo quiero gusta gustaría pensar vemos vale
    claro mira oye perdón disculpa encantado encantada contento contenta cansado cansada ocupado
    ocupada listos ahorita entiendo tienes puedes quieres sabes hacemos hiciste funcionó cambié
    abrí instalé probé
    """
)

FR_WORDS = _words(
    """
    à accès afin ai aide aider aie ainsi ajouter aller alors ami année appel après argent article
    as assez au aucun aujourd'hui aussi autre autres aux avant avec avez avis avoir avons
    beaucoup besoin bien bon bonjour bonne bonsoir bureau ça car cas ce ceci cela celle celui ces
    cet cette chaque chez chose choses clair code commande comme comment compte content contente
    corriger créer dans de déjà demain demande depuis dernier des deux devoir dire dis dit doit
    donc donner dont dossier droit du écrire effet elle elles en encore enfin ensemble entre
    envoyer erreur essayer est et étaient était été être eu eux exemple facile faire fait fatigué
    fatiguée faut faux fenêtre fichier fin fois fonction fonctionne font grand grande groupe haut
    heure heureux heureuse homme ici idée il ils je jamais jour journée jours juste la là le les
    leur leurs lien ligne lire liste long lui ma main maintenant mais manière me même merci mes
    message mettre mieux moi moins moment mon monde mot mots ne ni nom nombre non nos notre nous
    nouveau nouvelle numéro objet on ont ou où oui page par parce parler partie pas passer pendant
    personne petit petite peu peut peux place plus point possible pour pourquoi pouvez premier
    prendre problème projet puis quand que quel quelle quelque question qui quoi raison réponse
    résultat rien sa salut sans se semaine serveur service ses si simple solution son sont sortie
    sous sujet suis sur système ta tâche te temps tes texte toi ton toujours tous tout toute
    toutes travail travailler très trop trouver tu un une utiliser valeur vers version vie ville
    voici voilà voir vos votre vouloir vous vrai vraiment y désolé désolée vite ok bientôt hier
    peut-être pourrais voudrais aimerais besoin fichiers dossiers erreurs marche marché essayé
    acheter appeler apprendre arriver attendre avant-hier avancer bas beau belle blanc bleu
    boîte bout cause certain changer chercher choisir commencer compris comprendre connaître
    contre côté courir court croire début dernière derrière devant différent difficile donnée
    données dur écran enlever entendre entrer envie environ espace essai été faible femme fermer
    finir fort gauche gens grave gros guère habiter hors image important impossible jeune jouer
    laisser léger lent lentement lever libre loin lourd mal malade manger marcher matin mauvais
    meilleur mesure mettre mois montrer mort moyen noir nouvelles nuit ordinateur ouvrir paraître
    parfait partir payer penser perdre plein plusieurs porter poser pouvoir près presque prêt
    propre quitter recevoir regarder rendre rester retour revenir rouge savoir sembler sentir
    seul seulement soir souvent suite suivant tard tellement tenir terminer tomber tôt tourner
    vert vide vieux vouloir vrais
    """
)

DE_WORDS = _words(
    """
    ab abend aber alle allem allen aller alles als also am an andere anderen ändern antwort arbeit
    arbeiten art auch auf aufgabe aus bei beim benutzen besser bild bin bis bist bitte da dabei
    damit danke dann das dass datei dateien daten dem den denken denn der des deutsch dich die
    dies diese diesem diesen dieser dinge dir doch dort du durch ein eine einem einen einer eines
    einfach ende endlich er es etwas euch fall falsch fehler fenster fertig finden frage fragen
    frei freund für ganz geben gegen gehen genau gerne gestern gibt glücklich groß gut habe haben
    hat hatte hause heiß heißt helfen heute hier hilfe hoch ich idee ihm ihn ihr ihre im immer in
    ist ja jetzt kann kaputt kein keine klein kommen können lang langsam lassen laufen leider lesen
    leute liste machen man mann mehr mein meine meldung mich mir mit morgen müde muss nach name
    neu nicht nichts noch nummer nun nur ob oben oder ohne ordner richtig sagen schnell schon
    schreiben sehen sehr sein seine seite senden setzen sich sicher sie sind so soll spiel stehen
    suchen tag teil text über uhr um und uns unser unten unter ursache verwenden viel viele
    vielleicht vom von vor war waren warum was weg weil weiter welt wenn wer werden wichtig wie
    wieder wir wird wissen wo woche wort wurde zahl zeile zeit ziehen zu zum zur zurück zusammen
    zwei klar okay genauso eigentlich gleich wirklich natürlich trotzdem schön super toll prima
    leicht schwer froh traurig hallo tschüss gerade bereits sofort später
    alt anfang angst anrufen antworten arm auge bald baum bauen bekommen bekannt beginnen
    beide bekommt bereit berg bleiben blau brauchen brief bringen bruder buch dafür daher dank
    darf darüber deshalb dick dort draußen drei dunkel dürfen eben ecke ehrlich eins einige
    einmal eltern erklären erst erste erzählen essen fahren fangen fast fehlt feld fest feuer
    finde fliegen folgen fremd früh fühlen führen füllen funktioniert gar gefallen gehören geld
    gelb gemacht genug gern gesagt gesehen gewesen glauben grün haus hand hart heben hell hören
    hund innen interessant jahr jede jeder jung kalt kaufen kennen kind kinder klappt kopf kosten
    kurz lachen land laut legen lernen letzte lieb lieber links mal manchmal meinen menschen
    minute möchte möglich monat müssen mutter nacht nahe neben nehmen nein nett nie oft ort paar
    rechts rot ruhig sache schlecht schließen schwarz schwester sitzen sohn sonst spät sprechen
    stadt stark stellen stunde tun tür vater verstehen voll vorher wahr wald wasser weiß weit
    wenig wohnen wollen zeigen ziemlich zimmer
    """
)

IT_WORDS = _words(
    """
    a abbiamo ad adesso agli aiuto al alla alle allo allora altra altre altri altro anche ancora
    aprire avere aveva bello bene brutto buono cambiare caso cercare che chi chiamare chiaro ci
    ciao codice come comando con conto corretto cosa così creare da dal dalla dato dati dei del
    della delle dello di dire domanda domani dopo dove due e è ecco era errore esempio essere fa
    fare felice file fine finestra funziona funzione gli giorno grande grazie gruppo ha hai hanno
    ho i idea il in io la lavorare lavoro le lei li lista lo loro lui ma me mi mia mio modo molto
    mondo ne nel nella no noi nome non nostro numero nuovo o oggi ogni ora pagina parola parte
    pensare per perché persona piccolo più poco poi posso problema progetto prova può punto qual
    quale quando quanto quella quelle quello questa queste questi questo qui risposta risultato
    sbagliato scrivere se sei sempre senza settimana si sì sia siamo sicuro sistema soluzione sono
    stanco stanca stato stesso su sua subito sue sul sulla suo tanto te tempo testo ti tra trovare
    tu tutta tutti tutto un una uno usare valore vedere vero versione vi vita voi volta scusa
    prego benissimo certo davvero adesso purtroppo invece insomma comunque
    acqua alto amico anno anni aspettare avanti basso bianco breve cambio camera capire casa
    chiedere chiudere cominciare conoscere contento cosa credere dentro detto diverso dormire
    entrare facile fatto fermare finire forse fuori giusto grazie guardare ieri importante
    insieme lasciare leggere lento lontano lungo male mangiare meglio meno mettere mese messaggio
    metà momento morto nero niente notte nulla occhio ok ormai parlare partire passare paura
    perdere pieno portare possibile potere prendere presto prima primo pronto proprio quasi
    restare ricordare rosso sapere sentire sera servire solo spesso stare strada tardi tenere
    terra tornare troppo uomo uscire vecchio venire verde vicino vivere volere giorni cose
    """
)

PT_WORDS = _words(
    """
    a abrir agora ainda ajuda ajudar algo alguém algum alguma ali amanhã ao aos apenas aqui
    arquivo arquivos as assim até bem boa bom cada caminho certo código coisa com comando como
    conta correto criar da dado dados das de dela dele depois dia dias dizer do dos e é ela ele
    eles em entre era erro essa esse está estão estar estou eu exemplo fazer feliz foi função
    funciona grande há hoje ideia isso isto já janela lá lista lugar mais mas me mensagem mesmo
    meu minha muito muitos mudar na não nas nem no nome nos nós nossa nosso novo num numa número
    o obrigado obrigada olá os ou página palavra para parte pasta pela pelo pergunta pessoa
    pequeno pode por porque problema projeto quando que quem resposta resultado se sem semana ser
    seu sistema só sobre solução sou sua também tem tempo tenho texto trabalho tudo um uma usar
    vai valor ver versão vez vida você vocês cansado cansada contente desculpa beleza tchau
    legal valeu claro preciso quero
    achar acho agora antes aquele aquela atrás baixo bastante branco cabeça casa causa cedo
    chegar coisas começar conhecer continuar contra crer cá deixar dentro desde devagar diferente
    difícil dinheiro dois durante embora enquanto então entrar escrever esperar estava falar
    fácil falta fechar ficar fim forma frente gente gostar hora homem lado ler levar longe mal
    mãe mau melhor menos mês morrer mostrar mulher nada nenhum noite nunca outro outra pai parar
    parecer partir passar pensar perder perto pior pôr pouco precisar primeiro pronto quase
    querer rápido sabe saber sair sempre sentir seguir talvez tarde ter tirar trazer três vamos
    vermelho verde vez viver voltar vou
    """
)

NL_WORDS = _words(
    """
    aan al alle als alstublieft altijd antwoord bedankt ben bericht bestand bestanden bij blij dag
    daar dan dank dat de deze die dingen dit doen door dus een eerste en er fout gebruiken
    gebruiker geen goed graag groot haar had heb hebben heeft heel helpen hem het hier hij hoe
    hulp hun idee ik in is ja je jij kan klaar klein kom komen kunnen lang lijst maar maken me meer
    mensen met mij mijn misschien moet morgen na naam naar niet niets nieuw nog nu nummer of om
    onder ons ook op oud over pagina probleem project regel snel te tekst tijd tot u uit uw van
    vandaag veel voor vraag waar waarom wat we week wel werd werk werken weten wie wij wil worden
    zal ze zeggen zei zich zien zij zijn zo zoeken zonder zou hallo hoi doei moe gewoon echt
    natuurlijk eigenlijk precies even
    achter af alleen allebei andere avond beetje begin beginnen beter bijna binnen blijven boek
    boven breken brengen buiten dacht denk denken deur dichtbij doe doet dood drie duur eens eerst
    eten gaan gaat gauw gedaan geen geld gelijk genoeg geven gezien gisteren goedemorgen halen
    hand hart helemaal hoofd horen houden huis iemand iets jaar jong kamer kijken kind kinderen
    komt koud krijgen kwam laat laatste lachen land langzaam later leren leuk lezen liggen
    maand moeder moeilijk mogen moment nacht nee nemen nieuwe nooit ochtend oké omdat oog open
    ouders paar plaats praten rood schrijven slecht soms spelen staan stad straat tafel twee
    vader vallen vast vinden vol vragen vrij vroeg wachten weer weg weinig wereld wit woord zelf
    zeker zitten zoals zwart
    """
)

TECH_WORDS = _words(
    """
    abstract accounts admin agent ai alert alias alpine amazon analytics android angular ansible
    apache api apis app appendix apple apps apt arch architecture argparse args arguments argv
    array arrays ascii assert async atom attributes audio auth authentication authorization
    automation await aws azure babel backend backup backups bash batch benchmark beta binary
    bitbucket blob bool boolean boot bootstrap branch branches browser buffer bugfix bugs build
    builder builds bundle bundler buttons byte bytes cache caching callback cargo cd certificate
    changelog channel channels charts chmod chrome chromium ci circleci class classes clang cli
    client clients clone cloud cloudflare cluster cmake cmd codebase codes columns command commands
    commit commits compile compiler component components composer config configs configuration
    connection console const constants container containers controller controllers cookie cookies
    cpp cpu crate crates credentials cron crud css csv cuda curl daemon dashboard database
    databases dataset debian debugger debugging decorator def dependencies dependency deploy
    deployed deployment deprecated dev devops dialog diff dir directories directory dist distro
    django dns docker dockerfile docs documentation dom domain dotenv dotnet download driver ec2
    echo ecs editor elasticsearch elif emacs email emails encoding endpoint endpoints enum env
    eslint events exception exceptions exe export extension extensions fastapi faq fedora fetch
    fields filename files filter firebase firefox flask float folder folders font fonts fork forms
    framework frontend func functions gcc gcp gem getting git github gitignore gitlab go golang
    google gradle graph graphql grep groups guide gulp handler handlers hash hashmap header headers
    helm heroku homebrew hook hooks host hostname hosts html http https icon icons ide implement
    implementation import imports index init input inputs installation installed installer
    instance int integer integration intellij interface interfaces introduction ios ip items java
    javascript jenkins jest jira jobs join jquery js json jsx jupyter jwt kafka kernel keys kotlin
    kubectl kubernetes labels lambda laptop laravel layout layouts lib libraries library license
    limitations lint linter linux listener lists localhost log logger logging login logout logs
    lua mac macbook macos main make makefile malloc markdown maven max menu menus merge merged
    messages metadata methods middleware migration min mobile mock model models module modules
    mongo mongodb monorepo mysql namespace nan nginx nil node nodejs notebook npm npx null numpy
    oauth object objects offset openai openssl options oracle overview package packages pandas
    param parameters params parser patch payload pdf performance perl permissions php pid pip
    pipeline pipelines plugin plugins pod pods pointer port ports postgres postgresql powershell
    preferences prerequisites prettier println printf prod production profile profiling prompt
    props protected proto protobuf proxy pypi pytest python queries queue queues quickstart rails
    raises rake react readme redis redux refactor regex release releases remote render repo repos
    repository requests requirements responses rest returns roadmap routes router rows rspec ruby
    runner runtime rust sass scala schema scripts sdk secrets selenium sessions settings setup
    shell sidebar slack socket spring sql sqlite src ssh ssl stderr stdin stdout storage streams
    struct styles subprocess sudo svelte svg swift sync syntax tag tags tcp templates terminal
    terraform testing thread threads timeout timestamp tls todo token tokens topics traceback
    troubleshooting tsx tuple tutorial typescript ubuntu udp ui undefined unicode unittest unix
    upload uri url urls usb usage utf utils uuid variables vector venv vercel videos views vim
    virtualenv vite void vscode vue wasm webhook webpack websocket widget wifi windows wiki
    workers workflow workflows wsl xml yaml yarn yield zip zsh true false none self this super
    return try except finally raise catch throw static public final override extends implements
    typedef goto continue elif while foreach loop range var let fn mut impl trait where insert
    drop alter inner outer having values into rollback println stack overflow hotfix tests
    unit integration staging snapshot linux kotlin kernel python3 pip3 conda anaconda pycharm
    jetbrains notion figma postman swagger openapi grafana prometheus datadog sentry kibana
    splunk vagrant virtualbox vmware hyper wsl2 bash5 cmdlet winget scoop chocolatey brew
    celery gunicorn uvicorn pydantic sqlalchemy alembic poetry ruff mypy black isort flake8
    pylint tox nox pipenv pyenv setuptools wheel twine hatch hatchling uv pnpm deno bun nextjs
    nuxt tailwind vitest playwright cypress mocha jasmine karma storybook electron tauri qt gtk
    tkinter pygame opencv pillow scipy matplotlib seaborn sklearn tensorflow pytorch torch keras
    huggingface transformers langchain ollama llm llms gpu cudnn mkl openmp mpi rabbitmq celeryd
    supervisor systemd systemctl journalctl launchd cronjob crontab nginx apache2 caddy traefik
    envoy istio consul vault nomad packer pulumi cdk cloudformation serverless netlify render
    fly railway supabase planetscale neon cockroachdb cassandra dynamodb couchdb neo4j influxdb
    clickhouse snowflake bigquery redshift airflow dagster prefect dbt spark hadoop hive presto
    trino flink beam kinesis sqs sns s3 iam vpc subnet ami eks gke aks acr ecr gcr registry
    artifactory nexus sonarqube codecov coveralls dependabot renovate precommit husky lerna nx
    turborepo rollup esbuild swc parcel gatsby remix astro solid preact lit stencil ember
    backbone meteor express koa nest hapi fastify sinatra hanami phoenix elixir erlang haskell
    ocaml clojure lisp scheme racket julia matlab fortran cobol pascal delphi groovy dart flutter
    xamarin unity unreal godot blender autocad excel word outlook teams zoom discord telegram
    server servers client whatsapp signal gmail dropbox onedrive sharepoint confluence trello
    asana linear clickup
    """
)

AMBIGUOUS_NAMES = _words(
    """
    will mark grace may rose bill art hope faith sky paz luz rosa sol mercedes angel pat sunny
    summer june april august
    """
)

PARTICLES = _words("de del la las los van der den von da das do dos di du le bin al ter")

WEEKDAYS = _words(
    """
    monday tuesday wednesday thursday friday saturday sunday lunes martes miércoles jueves viernes
    sábado domingo lundi mardi mercredi jeudi vendredi samedi dimanche montag dienstag mittwoch
    donnerstag freitag samstag sonnabend sonntag lunedì martedì mercoledì giovedì venerdì sabato
    domenica segunda terça quarta quinta sexta segunda-feira terça-feira quarta-feira
    quinta-feira sexta-feira maandag dinsdag woensdag donderdag vrijdag zaterdag zondag
    """
)

MONTHS = _words(
    """
    january february march april may june july august september october november december enero
    febrero marzo abril mayo junio julio agosto septiembre setiembre octubre noviembre diciembre
    janvier février mars avril mai juin juillet août septembre octobre novembre décembre januar
    februar märz april mai juni juli august september oktober november dezember gennaio febbraio
    marzo aprile maggio giugno luglio agosto settembre ottobre novembre dicembre janeiro
    fevereiro março abril maio junho julho agosto setembro outubro novembro dezembro januari
    februari maart april mei juni juli augustus september oktober november december
    """
)

NATIONALITIES = _words(
    """
    english british american canadian mexican spanish french german italian portuguese dutch
    belgian swiss austrian irish scottish welsh european brazilian argentinian argentine chilean
    colombian peruvian venezuelan cuban chinese japanese korean indian russian polish ukrainian
    swedish norwegian danish finnish greek turkish arabic arab israeli egyptian moroccan african
    australian catalan basque galician latin hindi español española españoles inglés inglesa
    francés francesa alemán alemana italiano italiana portugués portuguesa holandés holandesa
    neerlandés belga suizo suiza europeo europea americano americana mexicano mexicana argentino
    colombiano colombiana chileno chilena peruano peruana chino china japonés japonesa ruso rusa
    catalán catalana vasco vasca gallego gallega anglais anglaise français française allemand
    allemande italien italienne espagnol espagnole portugais portugaise néerlandais néerlandaise
    belge suisse européen européenne américain américaine canadien canadienne mexicain
    mexicaine chinois chinoise japonais japonaise russe deutsch deutsche deutscher englisch
    engländer engländerin französisch franzose französin italienisch italiener italienerin
    spanisch spanier spanierin portugiesisch portugiese niederländisch holländisch niederländer
    österreicher österreicherin schweizer schweizerin europäer europäerin amerikaner
    amerikanerin inglese francese tedesco tedesca spagnolo spagnola portoghese olandese
    svizzero svizzera europei americani cinese giapponese russo inglês francês alemão alemã
    espanhol espanhola holandês brasileiro brasileira europeu europeia americano chinês
    japonês nederlands nederlander nederlandse engels engelse frans franse duits duitse
    italiaans italiaanse spaans spaanse portugees portugese belg belgisch vlaams europees
    amerikaans amerikaanse
    """
)

ROLE_WORDS = _words(
    """
    user human assistant system tool ai bot agent claude chatgpt gpt gemini copilot codex llama
    mistral grok
    """
)

# Words for "user" and "assistant" in the other languages, with the spellings people type
# without diacritics. A speaker label made of them counts as a role label, like "User:", and
# never registers as a person.
LABEL_ROLE_WORDS = _words(
    """
    usuario usuaria asistente utilisateur utilisatrice benutzer benutzerin nutzer nutzerin
    assistent assistentin utente assistente usuário utilizador utilizadora gebruiker
    użytkownik uzytkownik użytkowniczka uzytkowniczka asystent asystentka
    uživatel uzivatel uživatelka uzivatelka asistent asistentka
    användare anvandare användaren anvandaren assistenten
    bruger brugeren bruker brukeren
    käyttäjä kayttaja avustaja
    utilizator utilizatorul utilizatoare asistentul asistentă asistenta
    kullanıcı kullanici asistan
    """
)

# Assistants whose name is no person's name. They count only as role labels, matched
# with casefold() and no accent folding: a speaker label or a greeting made of them
# registers no person. Assistant names that people also have (Siri, Alexa, Bard, which
# folds to Bård) are left out, since a leak is worse than a lost label.
ASSISTANT_NAMES = _words(
    """
    perplexity cursor qwen
    """
)

ADDRESSEES = _words(
    """
    all everyone team guys folks there world sir madam customer friend todos equipo tous alle
    tutti pessoal allemaal
    """
)

# Titles that are never a name of their own. A candidate made only of them is no person, and
# none of them is a single-word alias of a longer name it leads, unless that name is a seed.
# They match exactly, with a trailing dot stripped. A title that is also a name is not
# listed: a pack name ("Pan", "Sayın", "Dona", and "Doña", which key() folds to "dona") or a
# given name ("Sig", as in Sigurd or Sigrid).
CORE_TITLES = _words(
    """
    Mr Mrs Ms Mx Dr Prof Sir Madam Herr Frau Sr Sra Srta Mme Mlle Dott Dl Dna Dhr Mevr
    Domnul Doamna
    """
)

LABEL_STOPLIST = (
    _words(
        """
    error warning note notes todo fixme file files info debug step steps q a question answer input
    output example result summary status usage response request prompt context command hint tip
    fix cause expected actual pros cons pro con problem solution server client option before after
    why how what goal plan risk impact changes test tests commit branch total name date time
    subject from to cc
    errors warnings infos questions answers inputs outputs examples results summaries statuses
    usages responses requests prompts contexts commands hints tips fixes causes problems solutions
    servers clients options goals plans risks impacts commits branches totals names dates times
    subjects owner owners priority priorities severity findings finding verdict reviewer reviewers
    background conclusion conclusions coverage phase phases stage stages timeline rationale
    skipped regards overview details detail issues issue scope decision decisions update updates
    task tasks done next system tool tools agent agents model models bot bots assistant user users
    human ai author assignee reporter labels milestone milestones version versions environment
    description title type component components references links attachments comment comments
    workaround assumptions constraints requirements dependencies deliverables recommendations
    observations metrics methodology approach alternatives tradeoffs limitations appendix glossary
    introduction overview changelog features bugs notice warnings passed failed failures blocking
    important optional minor major critical high medium low severity reason reasons source sources
    resumen errores avisos resultados ejemplos notas cambios pasos estado contexto objetivo
    objetivos alcance riesgos preguntas respuestas decisión decisiones actualización tareas hecho
    siguiente contras ejemplo resultado respuesta solicitud sistema herramienta agente modelo
    usuario humano asistente conclusión antecedentes detalles problemas soluciones salida entrada
    prioridad gravedad hallazgos veredicto revisor cobertura fase etapa cronograma justificación
    omitido saludos nota pregunta
    résumé erreurs avertissements résultats exemples aperçu détails étapes modifications
    correctifs problèmes sortie entrée statut contexte objectif objectifs portée risques réponses
    décision décisions tâches suivant avantages inconvénients exemple résultat réponse requête
    système outil modèle utilisateur humain priorité gravité constats verdict relecteur
    couverture calendrier justification ignoré
    zusammenfassung fehler warnungen ergebnisse beispiele überblick übersicht schritte notizen
    änderungen korrekturen probleme ausgabe eingabe kontext ziel ziele umfang risiken fragen
    antworten entscheidung entscheidungen aktualisierung aufgaben erledigt nächste vorteile
    nachteile beispiel ergebnis anfrage werkzeug modell benutzer mensch assistent fazit
    hintergrund priorität schweregrad befunde urteil prüfer abdeckung stufe zeitplan begründung
    übersprungen hinweis hinweise
    riepilogo sommario errori avvisi risultati esempi panoramica dettagli passi passaggi
    modifiche correzioni problemi uscita ingresso stato contesto obiettivo obiettivi ambito
    rischi domande risposte decisione decisioni aggiornamento piano attività prossimo vantaggi
    svantaggi esempio risultato risposta richiesta strumento agente modello utente umano
    assistente conclusione gravità verdetto revisore copertura tappa cronologia motivazione
    saltato
    resumo erros resultados exemplos visão detalhes passos alterações mudanças correções
    saída escopo âmbito riscos perguntas respostas decisão decisões atualização plano tarefas
    feito próximo prós exemplo pedido ferramenta usuário utilizador conclusão prioridade
    gravidade veredito justificativa ignorado
    samenvatting fouten waarschuwingen resultaten voorbeelden overzicht stappen notities
    wijzigingen oplossingen problemen uitvoer invoer doel doelen reikwijdte risico risico's
    vragen antwoorden besluit beslissing beslissingen taken volgende voordelen nadelen
    voorbeeld resultaat verzoek systeem hulpmiddel gebruiker mens conclusie achtergrond
    prioriteit bevindingen oordeel beoordelaar dekking stadium tijdlijn onderbouwing overgeslagen
    """
    )
    | LABEL_ROLE_WORDS
)

FUNCTION_WORDS = (
    _words(
        """
    is am are was were be been and or but not no nor here there from the a an i me my mine we us
    our you your he him his she her it its they them their this that these those to of in on at
    for with by as so if then than also just only really very please thanks thank hi hello hey
    yes ok okay sure who what when where why how which today now still too well
    y e o u el los las un una unos es soy son era pero sí aquí allí que qué por para con en mi
    tu su este esta eso gracias hola muy también
    et ou mais est suis je tu il elle les une des ici là que pour avec en mon ma mes ce cette
    merci bonjour très aussi
    und oder aber ist bin ich du er sie es der die das ein eine einen hier nicht mit für mein
    meine danke hallo sehr auch
    ed è sono io lui lei il lo gli una qui che per con non mio mia grazie ciao molto anche
    ou mas é sou eu ele ela os as um uma aqui para com não meu minha obrigado olá muito também
    en of maar ben ik jij hij zij het een hier niet met voor mijn dank hallo heel ook
    """
    )
    - PARTICLES
    - _words(
        """
    mac mc lei lui ele ela ma mi tu su ce lo una era ed ben son elle mio mia che per sí
    """
    )
)

STOPLIST = ROLE_WORDS | ADDRESSEES | WEEKDAYS | MONTHS | NATIONALITIES | LABEL_STOPLIST

# Used only where a common word may start a name after a greeting or honorific ("Mr Ali
# Demir"). ADDRESS_HEADS are the adjectives and greeting words that come before a word for the
# people addressed ("Queridos Amigos", "Mr Nice Guy"); ADDRESS_NOUNS are those words.
ADDRESS_HEADS = _words(
    """
    dear dearest my our nice good great lovely beautiful happy hiring new old big little young
    best kind warm fellow sweet
    queridos queridas querido querida estimados estimadas buenos buenas mis
    chers chères cher chère mes bons bonnes
    liebe lieber lieben liebes schön schöne schönen guten gute
    cari care cara caro carissimi carissime gentili gentile buon buona
    caros caras prezados prezadas prezado prezada bom boa meus minhas
    beste lieve geachte goede
    drodzy drogie drogi droga szanowni szanowny szanowna kochani
    milí milé milý vážení vážené dobrý
    kära kæreste kære kjære hyvä hyvät rakas
    dragi dragă dragilor stimați stimate
    sevgili değerli
    """
)
ADDRESS_NOUNS = _words(
    """
    friends friend people folks guys guy team teams manager managers colleagues colleague
    everybody family shot boss buddy pal mate mates readers user users
    amigos amigas amigo amiga colegas colega compañeros compañeras familia todos
    amis ami amie amies collègues collègue famille
    freunde freund freundin freundinnen leute kollegen kollege kolleginnen familie nochmal grüße
    grüsse
    amici amico amica amiche colleghi collega famiglia ragazzi ragazze ragazza ragazzo
    colegas família pessoal
    vrienden vriend collega's mensen familie
    przyjaciele koledzy państwo
    přátelé kolegové
    vänner kollegor venner kolleger kollegaer ystävät kollegat
    prieteni colegi
    arkadaşlar arkadaşım dostlar
    """
)

MAILBOX_STOPLIST = _words(
    """
    info sales support admin contact hello noreply no-reply donotreply team office billing help
    jobs hr press dev test mail user users service services marketing news newsletter security
    abuse postmaster webmaster hostmaster root accounts accounting finance legal privacy careers
    feedback notifications notification alerts alert system bot reply example demo first last
    name firstname lastname customer customers orders order shop store media social community
    partners partner developers api ops devops it tech hi hey staff all everyone general inquiries
    """
)

# Words that make a display name on an identity line an organization, team or service. Used
# only by the identity anchors.
ORG_WORDS = _words(
    """
    team teams engineering support reliability operations ops platform services service group
    department dept office division unit committee council board staff desk helpdesk admin
    administrators security release build infrastructure automation bot delivery subsystem
    notifications site quality assurance compliance legal finance marketing sales research
    analytics product products
    foundation project community maintainers developers contributors authority association
    society institute university labs lab packaging working
    company corporation holdings partners consulting ventures capital associates enterprises
    industries international global media agency bank insurance systems solutions technologies
    software network cloud studio center centre
    inc llc ltd corp co plc pty gmbh ag sa sl srl sarl sas spa bv nv oy ab as kg kft sro
    calendar calendars holidays events schedule reminders newsletter digest updates alerts
    """
)
# Two-letter legal suffixes are compared casefolded without accent folding, so the surname
# "Ås" is not taken for "AS".
_ORG_SHORT = _words("co ag sa sl bv nv oy ab as kg")

# Words used in examples and test data instead of a person. Used only by the identity anchors.
PLACEHOLDER_NAMES = _words(
    """
    foo bar baz qux quux corge grault garply plugh xyzzy thud
    lorem ipsum dolor amet consectetur adipiscing
    mustermann musterfrau fulano mengano zutano perengano tizio sempronio
    example sample demo dummy placeholder test tester testing fake mock stub
    user users admin default unknown anonymous anon nobody someone somebody guest null none
    undefined new contact account production staging database server localhost root
    hello world welcome
    """
)
PLACEHOLDER_PAIRS = frozenset({"john doe", "jane doe", "richard roe", "jane roe"})

EXCLUDED_ACCOUNTS = frozenset(
    {
        "public",
        "default",
        "default user",
        "all users",
        "administrator",
        "root",
        "runner",
        "user",
        "users",
        "ubuntu",
        "admin",
        "shared",
        "dev",
        "test",
        "git",
        "ec2-user",
        "vagrant",
        "docker",
        "node",
        "app",
        "www-data",
        "postgres",
        "pi",
        "guest",
    }
)

EXCLUDED_HOSTS = frozenset(
    {
        "localhost",
        "ubuntu",
        "debian",
        "fedora",
        "kali",
        "archlinux",
        "raspberrypi",
        "docker-desktop",
        "runner",
        "codespaces",
    }
)

# Frequent surnames that are also common words. A word from either set may follow an uncommon
# first word in a salutation, signature or honorific. COMMON_SURNAMES get a capitalized-only
# single-word alias; NOALIAS_SURNAMES (interjections, tool and language names, sentence-initial
# verbs and adjectives, and German nouns, which are always capitalized) get none, so only the
# full name is redacted.
COMMON_SURNAMES = _words(
    """
    park lane king hill wood bell moore fox stone marsh ward bush banks mills lake
    wells shaw holmes rivers baker turner carter walker hunter archer mason porter fisher
    cooper miller taylor webb butler bishop knight marshall woods brooks reed glass hart rice
    prieto calvo leal rubio blanco rojo delgado alegre cano herrero molina
    castillo romero serrano montes iglesias rey duque conde lobo prado toro
    paz luz sol valle torre olmo
    blanc roux brun fontaine chevalier mercier bonnet marchand berger moulin lebrun lacroix roy
    leroy
    becker wagner meyer neumann krause roth
    """
)

NOALIAS_SURNAMES = _words(
    """
    bravo read swift price page grant long short little strong rich sharp mayor brown white
    young green black gray grey cook hunt cross ford burns rose ball cuesta petit bois boucher
    winter sommer wolf koch bauer weber fischer schneider hahn vogel kaiser könig graf berg
    stein busch engel kraft fuchs klein lang jung weiss schwarz braun mann
    pastor field fields campo campos fuente hall wall sierra monte rico rio río cruz rosa
    santos vega
    """
)

WINDOWS_FOLDERS = frozenset(
    _words(
        """
    desktop documents downloads pictures music videos appdata onedrive favorites links contacts
    searches escritorio documentos descargas imágenes música vídeos favoritos vínculos contactos
    búsquedas bureau téléchargements images musique vidéos favoris liens recherches dokumente
    bilder musik favoriten kontakte suchvorgänge documenti immagini musica video preferiti
    collegamenti contatti ricerche download imagens músicas contatos pesquisas transferências
    bureaublad documenten afbeeldingen muziek favorieten koppelingen contactpersonen
    zoekopdrachten
    """
    )
    | {
        "saved games",
        "3d objects",
        "juegos guardados",
        "objetos 3d",
        "jeux enregistrés",
        "objets 3d",
        "gespeicherte spiele",
        "giochi salvati",
        "oggetti 3d",
        "jogos salvos",
        "opgeslagen games",
    }
)

TOPIC_WORDS = _words(
    """
    software hardware serie series série séries musique música musica musik muziek cine cinéma
    película deporte fútbol tecnología technologie informática informatique datos données
    ingeniero ingeniera ingénieur chef fan fans cocina cuisine
    """
)

COMMON_WORDS = (
    EN_WORDS
    | ES_WORDS
    | FR_WORDS
    | DE_WORDS
    | IT_WORDS
    | PT_WORDS
    | NL_WORDS
    | TECH_WORDS
    | TOPIC_WORDS
    | AMBIGUOUS_NAMES
)

_COMMON_KEYS = frozenset(key(w) for w in COMMON_WORDS)
_STOP_KEYS = frozenset(key(w) for w in STOPLIST)
_HARD_STOP_KEYS = frozenset(
    key(w) for w in ROLE_WORDS | ADDRESSEES | WEEKDAYS | MONTHS | NATIONALITIES
)
_CALENDAR_KEYS = frozenset(key(w) for w in WEEKDAYS | MONTHS | NATIONALITIES)
_DATE_KEYS = frozenset(key(w) for w in WEEKDAYS | MONTHS)
_COMMON_SURNAME_KEYS = frozenset(key(w) for w in COMMON_SURNAMES)
_NOALIAS_SURNAME_KEYS = frozenset(key(w) for w in NOALIAS_SURNAMES)
_KNOWN_SURNAME_KEYS = _COMMON_SURNAME_KEYS | _NOALIAS_SURNAME_KEYS
_LABEL_STOP_KEYS = frozenset(key(w) for w in LABEL_STOPLIST)
_ROLE_KEYS = frozenset(key(w) for w in ROLE_WORDS | LABEL_ROLE_WORDS)
_ASSISTANT_FOLDS = frozenset(w.casefold() for w in ASSISTANT_NAMES)
_MAILBOX_STOP_KEYS = frozenset(key(w) for w in MAILBOX_STOPLIST)
_ORG_KEYS = frozenset(key(w) for w in ORG_WORDS - _ORG_SHORT)
_PLACEHOLDER_KEYS = frozenset(key(w) for w in PLACEHOLDER_NAMES)


_COMMON_RAW = frozenset(unicodedata.normalize("NFC", w) for w in COMMON_WORDS)


def is_common(word: str) -> bool:
    if unicodedata.normalize("NFC", word).casefold() in _COMMON_RAW:
        return True
    return word.isascii() and key(word) in _COMMON_KEYS


def _plural_stems(k: str) -> tuple[str, ...]:
    if len(k) > 3 and k.endswith("es"):
        return (k, k[:-1], k[:-2])
    if len(k) > 3 and k.endswith("s"):
        return (k, k[:-1])
    return (k,)


def is_common_like(word: str) -> bool:
    if is_common(word):
        return True
    raw = unicodedata.normalize("NFC", word).casefold()
    stems = _plural_stems(raw)[1:]
    if word.isascii():
        return any(s in _COMMON_KEYS for s in stems)
    return any(s in _COMMON_RAW for s in stems)


def is_function_word(word: str) -> bool:
    return unicodedata.normalize("NFC", word).casefold() in FUNCTION_WORDS


def is_stop(word: str) -> bool:
    return key(word) in _STOP_KEYS


def is_core_title(word: str) -> bool:
    return (word[:-1] if word.endswith(".") else word) in CORE_TITLES


def is_title_only(words: Iterable[str]) -> bool:
    words = tuple(words)
    return bool(words) and all(is_core_title(w) for w in words)


def is_hard_stop(word: str) -> bool:
    return key(word) in _HARD_STOP_KEYS


def is_calendar(word: str) -> bool:
    return key(word) in _CALENDAR_KEYS


def is_date_word(word: str) -> bool:
    return key(word) in _DATE_KEYS


def is_common_surname(word: str) -> bool:
    return key(word) in _COMMON_SURNAME_KEYS


def is_noalias_surname(word: str) -> bool:
    return key(word) in _NOALIAS_SURNAME_KEYS


def is_known_surname(word: str) -> bool:
    return key(word) in _KNOWN_SURNAME_KEYS


def is_windows_folder(name: str) -> bool:
    return unicodedata.normalize("NFC", name).casefold() in WINDOWS_FOLDERS


def is_role_label(word: str) -> bool:
    return key(word) in _ROLE_KEYS or word.casefold() in _ASSISTANT_FOLDS


def is_label_stop(word: str) -> bool:
    return any(s in _LABEL_STOP_KEYS for s in _plural_stems(key(word)))


def is_mailbox_stop(word: str) -> bool:
    return key(word) in _MAILBOX_STOP_KEYS


def is_org_word(word: str) -> bool:
    return key(word) in _ORG_KEYS or unicodedata.normalize("NFC", word).casefold() in _ORG_SHORT


def is_placeholder(word: str) -> bool:
    return key(word) in _PLACEHOLDER_KEYS


def is_placeholder_pair(name: str) -> bool:
    return key(" ".join(name.split())) in PLACEHOLDER_PAIRS


def is_excluded_account(value: str) -> bool:
    return value.casefold() in EXCLUDED_ACCOUNTS


def is_excluded_host(value: str) -> bool:
    v = value.casefold()
    return v in EXCLUDED_HOSTS or v.startswith("codespaces-")
