from __future__ import annotations

from dataclasses import dataclass


def _w(text: str) -> tuple[str, ...]:
    return tuple(text.split())


@dataclass(frozen=True)
class Pack:
    code: str
    strong: tuple[str, ...]
    weak: tuple[str, ...]
    salutations: tuple[str, ...]
    signoffs: tuple[str, ...]
    honorifics: tuple[str, ...]
    weekdays: tuple[str, ...]
    months: tuple[str, ...]
    nationalities: tuple[str, ...]
    hard: tuple[str, ...]
    common: tuple[str, ...]
    ambiguous: tuple[str, ...]
    starters: tuple[str, ...]
    anchored: tuple[str, ...] = ()
    multi: tuple[str, ...] = ()
    # Titles that, right after a greeting, address a person by one surname ("Cześć Pani
    # Kowalska,"), and the words (roles, a few cities, "bóg") that follow such a title
    # in place of a name.
    greeting_titles: tuple[str, ...] = ()
    title_stops: tuple[str, ...] = ()


PL = Pack(
    code="pl",
    strong=("nazywam się", "nazywam sie", "mam na imię", "mam na imie"),
    weak=("jestem",),
    salutations=(
        "cześć",
        "czesc",
        "dzień dobry",
        "dzien dobry",
        "witam",
        "witaj",
        "szanowny",
        "szanowna",
        "szanowni",
        "drogi",
        "droga",
        "drodzy",
        "dziękuję",
        "dziekuje",
        "dzięki",
        "dzieki",
    ),
    signoffs=(
        "pozdrawiam",
        "pozdrawiam serdecznie",
        "serdecznie pozdrawiam",
        "pozdrowienia",
        "z poważaniem",
        "z powazaniem",
        "z wyrazami szacunku",
    ),
    honorifics=("Pan", "Pani"),
    weekdays=_w("poniedziałek wtorek środa czwartek piątek sobota niedziela"),
    months=_w(
        "styczeń luty marzec kwiecień maj czerwiec lipiec sierpień wrzesień październik "
        "listopad grudzień"
    ),
    nationalities=_w(
        "polak polka polski polska polskie niemiec niemka niemiecki anglik angielka angielski "
        "amerykanin amerykanka francuz francuzka francuski hiszpan hiszpanka hiszpański włoch "
        "włoszka włoski ukrainiec ukrainka ukraiński czech czeszka czeski rosjanin rosjanka "
        "rosyjski szwed szwedka"
    ),
    hard=_w(
        "wszystkim wszyscy wszystkich kochani zespół zespole świecie świat polsko pan pani panu "
        "pana panie panią państwo państwu"
    ),
    common=_w(
        """
        i w we nie na się z ze że to jest do jak co ale o tak po za od jego już czy tylko mi
        ten ta te tego tej tym przez jeszcze by może gdy który która które będzie będę są
        był była było były bardzo tu tutaj teraz dziś dzisiaj jutro wczoraj zawsze nigdy
        często też także więc bo jeśli kiedy gdzie dlaczego ile mój moja moje mojego twój
        twoja twoje nasz nasza nasze wasz wasza ich jej go mu ją nas was im ja ty on ona ono
        my wy oni one sam sama samo mnie mną tobą ciebie siebie sobie wszystko nic coś ktoś
        nikt każdy każda wiele dużo mało trochę dobrze źle dobry dobra dobre zły zła złe
        nowy nowa nowe stary stara stare duży duża duże mały mała małe pierwszy pierwsza
        drugi druga ostatni ostatnia jeden jedna dwa trzy cztery pięć dzień dni noc rano
        wieczór tydzień miesiąc rok lata czas raz razem praca pracy pracuję w domu dom domu
        szkoła szkoły miasto ludzie człowiek rzecz sprawa problem pytanie odpowiedź pomoc
        pomocy proszę przepraszam oczywiście naprawdę właśnie chyba pewnie zaraz potem wtedy
        dalej znowu ponownie super świetnie fajnie zmęczony zmęczona szczęśliwy szczęśliwa
        gotowy gotowa zadowolony zadowolona głodny głodna chory chora pewien pewna zajęty
        zajęta smutny smutna wolny wolna student studentka nauczyciel nauczycielka lekarz
        lekarka programista programistka inżynier tam stąd mam masz ma mamy macie mają mieć
        być byłem byłam chcę chcesz chce chciałbym chciałabym mogę możesz można muszę trzeba
        wiem wiesz myślę mówię robię idę jadę widzę lubię kocham szukam potrzebuję zrobić
        zrobiłem zrobiłam powiedzieć wiedzieć mówić pisać czytać pytać działa plik pliki kod
        błąd błędy dane strona program system wersja serwer projekt zadanie lista wiadomość
        serdecznie ogromnie wielkie wielki piękne pięknie dyrektor szkoły prezes zarządu
        dział obsługi klienta wsparcia obsługa wsparcie firma firmy zespołu wszystko gotowe
        jasne dobranoc dokładnie właściwie tamto gdzieś nigdzie wszędzie powrotem zewnątrz
        wewnątrz górze dole wkrótce później wcześnie późno długo dość całkiem wystarczy
        jedzenie woda kawa herbata pieniądze samochód telefon komputer książka słowo język
        imię adres rodzina dziecko dzieci mama tata przyjaciel kolega kraj droga ulica drzwi
        pokój stół godzina minuta łatwy trudny ważny ważne szybki wolno ciepły zimny długi
        krótki otwarty zamknięty okej doskonale idealnie
        """
    ),
    ambiguous=_w("kalina malina róża jagoda sam sama ty ona dom rok dane bo"),
    starters=_w(
        """
        dzisiaj dziś jutro wczoraj tutaj teraz proszę dziękuję cześć mam mamy jestem chcę
        chciałbym chciałabym czy jak co gdzie kiedy dlaczego ale to ten ta nie tak mój moja moje
        pracuję mieszkam
        """
    ),
    multi=("Pan", "Pani"),
    greeting_titles=("Pan", "Pani", "Panie"),
    title_stops=_w(
        """
        doktor doktorze doktorko profesor profesorze mecenas mecenasie dyrektorze dyrektorko
        prezesie kierownik kierowniku kierowniczko minister ministrze redaktor redaktorze
        inżynierze magister kapitanie komisarzu władzo sędzio pośle poseł premierze prezydent
        prezydencie rektorze dziekan dziekanie marszałku szefie szefowo kolego koleżanko
        kochana kochany boże jezu ordynatorze sierżancie starosto burmistrzu wójcie księże
        siostro bracie rektor senator senatorze marszałek burmistrz sędzia premier inżynier
        psycholog trener trenerze generale pułkowniku ambasadorze konsulu wojewodo
        inspektorze sołtysie radny radna przewodniczący przewodnicząca mistrzu kierowco
        sąsiedzie sąsiadko bóg warszawa kraków praha brno
        doktorka profesorka mecenaska dyrektor dyrektorka prezes prezeska kierowniczka
        ministra ministerka redaktorka inżynierka magistra kapitan kapitanka komisarz
        komisarka władza sędzina posłanka premierka prezydentka rektorka dziekanka
        marszałkini szefowa koleżanka ordynator ordynatorka sierżant sierżantka starościna
        burmistrzyni wójtka siostra senatorka psycholożka trenerka generał generałka
        pułkownik pułkowniczka ambasador ambasadorka konsul konsulka wojewodzina inspektor
        inspektorka sołtyska mistrzyni kierowczyni sąsiadka
        """
    ),
)

CS = Pack(
    code="cs",
    strong=(
        "jmenuji se",
        "jmenuju se",
        "mé jméno je",
        "me jmeno je",
        "moje jméno je",
        "moje jmeno je",
    ),
    weak=("jsem",),
    salutations=(
        "ahoj",
        "dobrý den",
        "dobry den",
        "vážený",
        "vazeny",
        "vážená",
        "vazena",
        "vážení",
        "vazeni",
        "milý",
        "milá",
        "děkuji",
        "dekuji",
        "děkuju",
        "dekuju",
        "díky",
        "diky",
        "zdravím",
        "zdravim",
        "čau",
        "cau",
    ),
    signoffs=(
        "s pozdravem",
        "se srdečným pozdravem",
        "se srdecnym pozdravem",
        "s úctou",
        "s uctou",
        "zdraví",
        "zdravi",
    ),
    honorifics=("Pan", "Paní", "Pani"),
    weekdays=_w("pondělí úterý středa čtvrtek pátek sobota neděle"),
    months=_w("leden únor březen duben květen červen červenec srpen září říjen listopad prosinec"),
    nationalities=_w(
        "čech češka český česká slovák slovenka slovenský němec němka německý angličan "
        "angličanka anglický američan američanka francouz francouzka polák rus ruska "
        "ukrajinec ukrajinka"
    ),
    hard=_w(
        "všem všichni všechny lidi světe svět česko čechy vy vás vám vámi pane pan paní "
        "kolegové kolegyně týme"
    ),
    common=_w(
        """
        a ale aby ani ano asi až bez bude budu by byl byla bylo byli být co což či dál dobře
        dnes do docela domů doma dost další den dny ho hodně i já jak jako jaký jaká je jeho
        jej její jen ještě jestli jiný jiná již jsem jsi jsme jste jsou k kam kde kdo kdy
        když ke klidně který která které kvůli lépe má mám máme máš mají mezi mi mít mně
        mnou moc mohu můžu může můžeme možná můj moje musím musí na nad ne než nebo něco
        někdo nějak není nic nikdy no nový nová nové o od opravdu pak po pod pokud potom pro
        proto proč protože před přes při právě pořád prosím rád ráda rychle s se sám sama
        samozřejmě skoro snad strašně stále své svůj ta tady tak také taky tam ten tento teď
        to toho tom tu tě ty tyto u už v ve velmi velký velká víc více však vždy vždycky z
        za zde zítra znovu že unavený unavená šťastný šťastná připravený připravená hotový
        hotová spokojený spokojená nemocný nemocná student studentka učitel učitelka lékař
        lékařka programátor programátorka inženýr práce práci domov dům škola školy město
        lidé člověk věc problém otázka odpověď pomoc dobrý dobrá dobré špatný špatná špatně
        starý stará malý malá první druhý druhá poslední jeden jedna dva tři čtyři pět noc
        ráno večer týden měsíc rok čas chci chceš chce chtěl chtěla bych mohl mohla vím víš
        myslím říkám dělám jdu jedu vidím hledám potřebuju potřebuji soubor kód chyba data
        stránka program systém verze server projekt úkol seznam zpráva odsud mockrát pěkně
        krásně srdečně moc ředitel ředitelka zákaznická zákaznický podpora podpory tým týmu
        firma společnost oddělení tohle tamto nikde všude zase zpátky venku uvnitř nahoře
        dole brzy později dlouho dříve úplně jídlo voda káva peníze auto telefon počítač
        kniha slovo jazyk jméno adresa rodina dítě děti máma táta přítel kamarád země cesta
        ulice dveře pokoj stůl hodina minuta lehký těžký důležitý správně rychlý pomalý
        teplý studený dlouhý krátký otevřený zavřený super skvělý skvěle výborně perfektní
        """
    ),
    ambiguous=_w("věra naděžda vlasta jaro sám ty ani rok tom jen milá"),
    starters=_w(
        """
        dnes zítra včera tady teď ale já jsem mám chci děkuji ahoj prosím ano ne to ten ta
        bydlím pracuji pracuju
        """
    ),
    multi=("Pan", "Paní", "Pani"),
    greeting_titles=("Pan", "Paní", "Pani", "Pane"),
    title_stops=_w(
        """
        doktor doktore doktorko profesore profesorko inženýre inženýrko magistře řediteli
        ředitelko předsedo kolego bože prezidente ministře starosto primátore hejtmane
        poslanče senátore rektore děkane docente mistře šéfe šéfová vrchní kamaráde učiteli
        učitelko faráři otče
        """
    ),
)

SV = Pack(
    code="sv",
    strong=("jag heter", "mitt namn är", "mitt namn ar"),
    weak=("jag är", "jag ar"),
    salutations=(
        "hej",
        "hejsan",
        "hallå",
        "tjena",
        "tjenare",
        "kära",
        "tack",
        "tusen tack",
        "god morgon",
    ),
    signoffs=(
        "med vänliga hälsningar",
        "vänliga hälsningar",
        "med vänlig hälsning",
        "vänlig hälsning",
        "bästa hälsningar",
        "hälsningar",
        "hälsning",
        "mvh",
        "tack",
        "kram",
        "allt gott",
    ),
    honorifics=(),
    weekdays=_w("måndag tisdag onsdag torsdag fredag lördag söndag"),
    months=_w(
        "januari februari mars april maj juni juli augusti september oktober november december"
    ),
    nationalities=_w(
        "svensk svenska svenskt svenskar norsk norska dansk danska finsk finska finländare tysk "
        "tyska engelsk engelska amerikan amerikansk amerikanska fransk franska spansk spanska"
    ),
    hard=_w("alla allihopa allihop världen sverige ni er gänget"),
    common=_w(
        """
        jag du han hon den det vi de mig dig honom henne oss dem min mitt mina din ditt dina
        sin sitt sina vår vårt våra ert era och eller men att som är var varit vara blir bli
        blev har hade ha kan kunde ska skulle vill ville måste får fick gör gjorde göra
        säger sa går gick kommer kom ser såg tror vet visste tycker känner inte nej ja jo nu
        då här där hit dit idag imorgon igår alltid aldrig ofta ibland redan fortfarande
        också bara mycket lite mer mest många få allt inget ingen något någon några vad vem
        när hur varför vilken vilket vilka så sådan även kanske självklart verkligen
        faktiskt precis just bra dålig dåligt bättre bäst stor stort stora liten litet små
        ny nytt nya gammal gammalt gamla första andra sista en ett två tre fyra fem dag
        dagar natt morgon kväll vecka månad år tid gång arbete jobb jobbet hemma hem skola
        stad människor folk sak problem fråga svar hjälp hjälpen tack tackar varsågod förlåt
        ursäkta välkommen trött glad ledsen redo klar färdig nöjd hungrig sjuk säker ledig
        upptagen student lärare läkare utvecklare ingenjör hemifrån på i till från med för
        om av utan under över efter före mellan genom vid hos mot sedan innan medan eftersom
        fast dock alltså väldigt jättemycket hemskt själv detsamma fil filer kod fel data
        sida program system version server projekt uppgift lista meddelande vänner kollegor
        kundtjänst kundtjänsten supporten teamet företaget hela kollegor detta denna dessa
        annan annat någonting ingenting överallt kvar igen tillbaka framåt ute inne uppe
        nere borta snart senare tidigt sent länge förut nyss ganska helt nog jätte dags mat
        vatten kaffe pengar bil telefon dator bok ord språk namn adress familj barn mamma
        pappa vän kompis land väg gata dörr rum bord timme minut lätt svår viktig rätt snabb
        långsam varm kall lång kort öppen stängd okej absolut gärna toppen kul trevligt
        jättebra perfekt
        """
    ),
    ambiguous=_w(
        """
        liv sol dag maj bo stig sten saga björn lo tor fred hans ros vilja ask jo han mina
        sina dina ville andra kära
        """
    ),
    starters=_w(
        """
        idag imorgon igår här nu jag vi och men det den tack hej hejsan kan har vill ska jobbar
        bor
        """
    ),
)

DA = Pack(
    code="da",
    strong=("jeg hedder", "mit navn er"),
    weak=("jeg er",),
    salutations=("hej", "hejsa", "kære", "tak", "mange tak", "tusind tak", "goddag", "god morgen"),
    signoffs=(
        "med venlig hilsen",
        "venlig hilsen",
        "de bedste hilsner",
        "bedste hilsner",
        "kærlig hilsen",
        "hilsen",
        "mvh",
        "tak",
    ),
    honorifics=(),
    weekdays=_w("mandag tirsdag onsdag torsdag fredag lørdag søndag"),
    months=_w(
        "januar februar marts april maj juni juli august september oktober november december"
    ),
    nationalities=_w(
        "dansk danske dansker norsk norske nordmand svensk svenske svensker tysk tyske tysker "
        "engelsk engelske englænder amerikansk amerikaner fransk franske franskmand"
    ),
    hard=_w("alle allesammen verden danmark de dem deres jer"),
    common=_w(
        """
        jeg du han hun den det vi i mig dig ham hende os min mit mine din dit dine sin sit
        sine vores jeres og eller men at som er var været være bliver blive blev har havde
        have kan kunne skal skulle vil ville må måtte får fik gør gjorde gøre siger sagde
        går gik kommer kom ser så tror ved vidste synes føler ikke nej ja jo nu da her der
        idag igår altid aldrig ofte allerede stadig også bare meget lidt mere mest mange få
        alt intet ingen noget nogen nogle hvad hvem hvor hvornår hvordan hvorfor hvilken
        hvilket hvilke sådan selv måske selvfølgelig virkelig faktisk præcis lige godt god
        dårlig dårligt bedre bedst stor stort store lille små ny nyt nye gammel gammelt
        gamle første anden andet sidste en et to tre fire fem dag dage nat morgen aften uge
        måned år tid gang arbejde arbejdet job hjemme hjem skole by mennesker folk ting
        problem spørgsmål svar hjælp hjælpen tak velkommen undskyld træt glad ked klar
        færdig tilfreds sulten syg sikker ledig optaget studerende lærer læge udvikler
        ingeniør på til fra med for om af uden under over efter før mellem gennem ved hos
        mod siden inden mens fordi dog altså rigtig rigtigt fil filer kode fejl data side
        program system version server projekt opgave liste besked venner kollegaer kolleger
        kunde kunder kundeservice teamet firmaet hele dette denne disse andre nogensinde
        ingenting overalt igen tilbage ude inde oppe nede væk snart senere tidligt sent
        længe ganske helt nok mad vand kaffe penge bil telefon computer bog ord sprog navn
        adresse familie barn børn mor far ven land vej gade dør værelse bord time minut let
        svær vigtig hurtig langsom varm kold lang kort åben lukket okay absolut gerne super
        sjovt dejligt fint perfekt
        """
    ),
    ambiguous=_w("liv sol dag maj bo stig sten ask lykke fred hans bjørn jo han ville nat"),
    starters=_w("idag her nu jeg vi og men det den tak hej kan har vil skal arbejder bor"),
)

NB = Pack(
    code="nb",
    strong=("jeg heter", "mitt navn er", "navnet mitt er"),
    weak=("jeg er",),
    salutations=(
        "hei",
        "heisann",
        "kjære",
        "takk",
        "tusen takk",
        "mange takk",
        "god morgen",
    ),
    signoffs=(
        "med vennlig hilsen",
        "vennlig hilsen",
        "beste hilsen",
        "kjærlig hilsen",
        "hilsen",
        "mvh",
        "takk",
    ),
    honorifics=(),
    weekdays=_w("mandag tirsdag onsdag torsdag fredag lørdag søndag"),
    months=_w("januar februar mars april mai juni juli august september oktober november desember"),
    nationalities=_w(
        "norsk norske nordmann nordmenn svensk svenske dansk danske tysk tyske engelsk engelske "
        "amerikansk amerikaner fransk franske"
    ),
    hard=_w("alle allesammen folkens verden norge dere de dem deres"),
    common=_w(
        """
        jeg du han hun den det vi meg deg ham henne oss min mitt mine din ditt dine sin sitt
        sine vår vårt våre og eller men at som er var vært være blir bli ble har hadde ha
        kan kunne skal skulle vil ville må måtte får fikk gjør gjorde gjøre sier sa går gikk
        kommer kom ser så tror vet visste synes føler ikke nei ja jo nå da her der idag
        alltid aldri ofte noen ganger allerede fortsatt også bare mye litt mer mest mange få
        alt ingenting ingen noe hva hvem hvor når hvordan hvorfor hvilken hvilket hvilke
        slik selv kanskje selvfølgelig virkelig faktisk akkurat bra god godt dårlig bedre
        best stor stort store liten lite små ny nytt nye gammel gammelt gamle første andre
        siste en ett to tre fire fem dag dager natt morgen kveld uke måned år tid gang
        arbeid jobb hjemme hjem skole by mennesker folk ting problem spørsmål svar hjelp
        hjelpen takk velkommen unnskyld beklager trøtt sliten glad lei klar ferdig fornøyd
        sulten syk sikker ledig opptatt student lærer lege utvikler ingeniør på i til fra
        med for om av uten under over etter før mellom gjennom ved hos mot siden innen mens
        fordi likevel altså veldig fil filer kode feil data side program system versjon
        server prosjekt oppgave liste melding venner kolleger kunde kunder kundeservice
        supportavdelingen teamet firmaet hele dette denne disse annen annet noensinne
        overalt igjen tilbake ute inne oppe nede borte snart senere tidlig sent lenge ganske
        helt nok mat vann kaffe penger bil telefon datamaskin bok ord språk navn adresse
        familie barn mor far venn land vei gate dør rom bord time minutt lett vanskelig
        viktig riktig rask langsom varm kald lang kort åpen stengt okei absolutt gjerne
        supert morsomt deilig fint perfekt
        """
    ),
    ambiguous=_w(
        """
        liv sol dag bo stig stein ask bjørn odd fred hans lykke tor jo han ville andre lei
        noe
        """
    ),
    starters=_w("idag her nå jeg vi og men det den takk hei kan har vil skal jobber bor"),
)

FI = Pack(
    code="fi",
    strong=("nimeni on", "minun nimeni on"),
    weak=("olen", "minä olen", "mina olen"),
    salutations=(
        "hei",
        "moikka",
        "terve",
        "hyvää päivää",
        "hyvaa paivaa",
        "hyvää huomenta",
        "hyvaa huomenta",
        "kiitos",
        "kiitti",
        "rakas",
        "hyvä",
    ),
    signoffs=(
        "terveisin",
        "ystävällisin terveisin",
        "ystavallisin terveisin",
        "parhain terveisin",
        "terkuin",
        "kiittäen",
        "kiittaen",
        "kiitos",
    ),
    honorifics=(),
    weekdays=_w("maanantai tiistai keskiviikko torstai perjantai lauantai sunnuntai"),
    months=_w(
        "tammikuu helmikuu maaliskuu huhtikuu toukokuu kesäkuu heinäkuu elokuu syyskuu lokakuu "
        "marraskuu joulukuu"
    ),
    nationalities=_w(
        "suomalainen suomalaiset ruotsalainen norjalainen tanskalainen saksalainen "
        "englantilainen amerikkalainen venäläinen virolainen ranskalainen"
    ),
    hard=_w("kaikki kaikille kaverit porukka maailma suomi te teille teitä"),
    common=_w(
        """
        minä sinä hän me he se ne mä sä minun sinun hänen meidän teidän heidän minulla
        sinulla on ole olen olet olemme olette ovat oli olin olisi ja tai mutta että kun jos
        koska niin myös vain vielä jo nyt sitten tänään huomenna eilen aina ei en et emme
        ette eivät kyllä joo juu mikä mitä missä mistä mihin milloin miksi miten kuka ketkä
        kuinka paljon vähän enemmän tämä tuo nämä nuo täällä siellä tässä tuossa hyvä huono
        hyvin iso pieni uusi vanha ensimmäinen toinen viimeinen yksi kaksi kolme neljä viisi
        päivä yö aamupäivä iltapäivä viikko kuukausi vuosi aika kerta työ töissä töitä
        kotona kotiin koulu koulussa kaupunki ihmiset asia ongelma kysymys vastaus apu
        avusta apua kiitos kiitti anteeksi tervetuloa väsynyt väsyksissä iloinen valmis
        tyytyväinen nälkäinen sairas varma vapaa kiireinen opiskelija opettaja lääkäri
        kehittäjä insinööri tiedosto tiedostot koodi virhe data sivu ohjelma järjestelmä
        versio palvelin projekti tehtävä lista viesti haluan haluaisin voin voisin täytyy
        tiedän luulen sanon teen menen tulen näen tarvitsen etsin kovasti todella tosi
        erittäin oikein ihan vaan asiakaspalvelu tukitiimi tiimi yritys kollegat ystävät
        minulle sinulle hänelle meille heille minut sinut hänet meidät heidät jotain joku
        jokin mitään kukaan mikään eikä sekä vai kuin vasta ehkä varmaan tietysti oikeastaan
        juuri melko liian tarpeeksi taas uudelleen myöhemmin ennen jälkeen aikaisin myöhään
        heti pian joskus usein harvoin koskaan ainakin lähes melkein noin tuolla sinne tänne
        tuonne ulkona sisällä alas ylös takaisin eteenpäin mukana yhdessä yksin talo koti
        auto ruoka vesi kahvi raha työpaikka tietokone puhelin kirja kieli nimi osoite homma
        juttu ystävä kaveri perhe lapsi lapset äiti isä mies nainen poika tyttö ihminen
        päivää huomenta iltaa hyvää kiva hieno mukava kaunis helppo vaikea tärkeä valmiina
        onnea selvä okei sama oma kolmas uudet vanhat puoli ensin lopuksi siis joten vaikka
        jotta kunnes ilman kanssa kautta mukaan vuoksi takia luona päällä edessä takana
        välissä vieressä ympäri kohti läpi yli tänä tällä viikolla kevät sää matka loma
        """
    ),
    ambiguous=_w(
        """
        lumi onni toivo aamu satu tuuli into ilta usva kaino sulo armas tyyne rauha lempi
        voitto valo ilo mina aika ole oli tai jos jo aina asia
        """
    ),
    starters=_w("tänään huomenna eilen nyt täällä ja mutta minä olen haluan kiitos hei asun teen"),
)

RO = Pack(
    code="ro",
    strong=(
        "mă numesc",
        "ma numesc",
        "numele meu este",
        "numele meu e",
        "mă cheamă",
        "ma cheama",
    ),
    weak=("sunt", "eu sunt"),
    salutations=(
        "bună",
        "buna",
        "bună ziua",
        "buna ziua",
        "bună dimineața",
        "bună dimineaţa",
        "buna dimineata",
        "dragă",
        "draga",
        "dragi",
        "stimate",
        "stimată",
        "stimata",
        "mulțumesc",
        "mulţumesc",
        "multumesc",
        "mersi",
    ),
    signoffs=(
        "cu stimă",
        "cu stima",
        "cu drag",
        "cu respect",
        "toate cele bune",
        "o zi bună",
        "o zi buna",
        "mulțumesc",
        "mulţumesc",
        "multumesc",
    ),
    honorifics=("Dl.", "Dna.", "Domnul", "Doamna"),
    weekdays=_w("luni marți miercuri joi vineri sâmbătă duminică"),
    months=_w(
        "ianuarie februarie martie aprilie mai iunie iulie august septembrie octombrie "
        "noiembrie decembrie"
    ),
    nationalities=_w(
        "român româncă română românesc românească moldovean moldoveancă maghiar german englez "
        "american francez italian spaniol rus"
    ),
    hard=_w("toți tuturor lume lumea românia românie dumneavoastră dumneata domnule doamnă"),
    common=_w(
        """
        și în la de pe cu nu da eu tu el ea noi voi ei ele mă mie mi te tine îți îl o ne vă
        le lor meu mea mei mele tău ta său sa nostru noastră este e sunt ești suntem sunteți
        era am ai are avem aveți au fost fi fie pot poți poate putem vreau vrei vrea vrem
        trebuie știu știi cred spun fac merg văd caut nevoie ce cine unde când cum care cât
        câte foarte mult mai puțin prea tot toate totul nimic ceva cineva nimeni fiecare
        aici acolo acum azi astăzi mâine ieri mereu niciodată des deja încă doar chiar sigur
        bine rău bun bună bune mare mic mică nou nouă vechi primul ultimul unu doi trei
        patru cinci zi zile ziua noapte dimineață dimineața seară săptămână lună an timp
        dată muncă serviciu acasă casă școală oraș oameni om lucru problemă întrebare
        răspuns ajutor ajutorul mulțumesc mersi scuze pardon obosit obosită fericit fericită
        gata pregătit pregătită mulțumit mulțumită flămând bolnav bolnavă sigură liber
        liberă ocupat ocupată student studentă profesor profesoară medic programator inginer
        fișier fișiere cod eroare date pagină program sistem versiune server proiect sarcină
        listă mesaj frumos anticipat prieteni colegi echipa echipă suport universitar
        director clienți firma dacă că pentru despre fără până după înainte între sub peste
        lângă spre prin către contra din dintre unui unei unor acest această acești aceste
        acel acea acei acele asta ăsta aia ăla aceasta acesta altul alta alții altele
        același aceeași oricine orice oricum totuși deci adică însă iar sau ori nici atunci
        apoi curând târziu devreme repede încet aproape departe sus afară uneori adesea rar
        probabil desigur bineînțeles evident tocmai numai abia mâncare apă cafea ceai mașină
        telefon calculator carte cuvânt limbă nume prenume adresă familie mamă tată copil
        copii fată băiat bărbat femeie prieten prietenă coleg colegă vecin drum stradă ușă
        cameră minut secundă vară iarnă primăvară toamnă vreme ușor greu important corect
        greșit rapid lent cald rece lung scurt deschis închis super minunat excelent perfect
        plăcere poftim salutări
        """
    ),
    ambiguous=_w("doina floarea dor crina viorica brândușa speranța mică lună draga dragă"),
    starters=_w(
        "astăzi azi mâine ieri aici acum și dar eu sunt am vreau mulțumesc bună lucrez locuiesc"
    ),
    multi=(),
)

TR = Pack(
    code="tr",
    strong=("benim adım", "benim adim", "adım", "adim", "ismim", "benim ismim"),
    weak=(),
    salutations=(
        "merhaba",
        "merhabalar",
        "selam",
        "selamlar",
        "sevgili",
        "değerli",
        "degerli",
        "teşekkürler",
        "tesekkurler",
        "teşekkür ederim",
        "tesekkur ederim",
        "çok teşekkürler",
        "cok tesekkurler",
        "günaydın",
        "gunaydin",
        "iyi günler",
        "iyi gunler",
        "sağol",
        "sagol",
    ),
    signoffs=(
        "saygılarımla",
        "saygilarimla",
        "saygılar",
        "saygilar",
        "sevgilerimle",
        "sevgiler",
        "iyi çalışmalar",
        "iyi calismalar",
        "teşekkürler",
        "tesekkurler",
        "selamlar",
    ),
    honorifics=("Sayın", "Sayin"),
    weekdays=_w("pazartesi salı çarşamba perşembe cuma cumartesi pazar"),
    months=_w("ocak şubat mart nisan mayıs haziran temmuz ağustos eylül ekim kasım aralık"),
    nationalities=_w("türk türkçe alman ingiliz amerikalı fransız rus italyan ispanyol yunan"),
    hard=_w("herkes herkese arkadaşlar millet dünya türkiye siz size sizi sizler sizlere"),
    common=_w(
        """
        ve bir bu da de ne için ile çok daha gibi var yok sen o biz onlar beni seni onu bizi
        bana sana ona benim senin onun bizim sizin onların evet hayır tamam şimdi bugün
        yarın dün burada orada şurada her hep hiç bazen artık hâlâ zaten sadece biraz az en
        nerede zaman nasıl neden niye hangi kaç şey hiçbir iyi kötü güzel büyük küçük yeni
        eski ilk son iki üç dört beş gün gece akşam hafta ay yıl kez iş işte evde ev okul
        şehir insanlar insan sorun soru cevap yardım yardımınız teşekkürler teşekkür sağol
        merhaba selam günaydın lütfen özür dilerim pardon hoş geldiniz yorgun hazır memnun
        aç hasta boş meşgul öğrenci öğretmen doktor geliştirici mühendis dosya dosyalar kod
        hata veri sayfa program sistem sürüm sunucu proje görev liste mesaj istiyorum
        isterim yapabilirim yapmak lazım biliyorum düşünüyorum söylüyorum yapıyorum
        gidiyorum geliyorum görüyorum arıyorum ihtiyacım ederim ediyorum hocam efendim abi
        abla kardeşim canım müşteri müşterimiz hizmetleri yetkili ekibi ekip şirket ki mi mı
        mu mü değil olarak kadar sonra önce bunu şunu bunlar şunlar çünkü eğer belki galiba
        herhalde mutlaka kesinlikle aslında gerçekten tabii tabi elbette sanki bile fazla
        hemen henüz yine tekrar asla genelde normalde içinde dışında üstünde altında yanında
        arasında karşı doğru göre rağmen beri dolayı yüzden itibaren birlikte beraber yalnız
        tek ayrı aynı başka diğer bütün tüm hepsi herşey hiçbiri bazı birkaç çoğu kimse
        birisi biri kendi kendim kendin kendisi adres telefon numara bilgisayar para araba
        yemek çay kahve kitap kelime isim soyadı aile baba çocuk kız oğlan erkek kadın
        arkadaş arkadaşım dost komşu ülke yol sokak kapı oda saat dakika öğle öğlen kolay
        zor önemli yanlış hızlı yavaş sıcak soğuk uzun kısa açık kapalı olur oldu peki haydi
        bakalım buyrun buyurun afiyet olsun geçmiş gelsin hoşça kal görüşürüz hoşgeldin
        hoşgeldiniz
        """
    ),
    ambiguous=_w(
        """
        deniz can umut mutlu hayat sevgi barış güneş yıldız kaya onur bahar yağmur bulut
        toprak ada nur gül özgür mert bora duygu sevda ateş tan aydın ümit derya şafak çiçek
        ırmak dünya selam emin kim ben ama sabah anne yani hadi ali
        """
    ),
    starters=_w(
        "bugün yarın dün ve ama ben biz şimdi burada teşekkürler merhaba lütfen evet hayır "
        "çalışıyorum yaşıyorum"
    ),
    anchored=("adım", "adim"),
)

PACKS: tuple[Pack, ...] = (PL, CS, SV, DA, NB, FI, RO, TR)
