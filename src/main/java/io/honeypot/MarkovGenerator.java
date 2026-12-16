package io.honeypot;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.*;

public class MarkovGenerator {

  // King Henry V
  private static final String DEFAULT_CORPUS = """
  O for a Muse of fire, that would ascend The brightest heaven of invention, A kingdom for a stage, princes to act And monarchs to behold the swelling scene! Then should the warlike Harry, like himself, Assume the port of Mars; and at his heels, Leash'd in like hounds, should famine, sword and fire Crouch for employment. But pardon, and gentles all, The flat unraised spirits that have dared On this unworthy scaffold to bring forth So great an object: can this cockpit hold The vasty fields of France? or may we cram Within this wooden O the very casques That did affright the air at Agincourt? O, pardon! since a crooked figure may Attest in little place a million; And let us, ciphers to this great accompt, On your imaginary forces work. Suppose within the girdle of these walls Are now confined two mighty monarchies, Whose high upreared and abutting fronts The perilous narrow ocean parts asunder: Piece out our imperfections with your thoughts; Into a thousand parts divide on man, And make imaginary puissance; Think when we talk of horses, that you see them Printing their proud hoofs i' the receiving earth; For 'tis your thoughts that now must deck our kings, Carry them here and there; jumping o'er times, Turning the accomplishment of many years Into an hour-glass: for the which supply, Admit me Chorus to this history; Who prologue-like your humble patience pray, Gently to hear, kindly to judge, our play. My lord, I'll tell you; that self bill is urged, Which in the eleventh year of the last king's reign Was like, and had indeed against us pass'd, But that the scambling and unquiet time Did push it out of farther question. But how, my lord, shall we resist it now? It must be thought on. If it pass against us, We lose the better half of our possession: For all the temporal lands which men devout By testament have given to the church Would they strip from us; being valued thus: As much as would maintain, to the king's honour, Full fifteen earls and fifteen hundred knights, Six thousand and two hundred good esquires; And, to relief of lazars and weak age, Of indigent faint souls past corporal toil. A hundred almshouses right well supplied; And to the coffers of the king beside, A thousand pounds by the year: thus runs the bill. This would drink deep. 'Twould drink the cup and all. But what prevention? The king is full of grace and fair regard. And a true lover of the holy church. The courses of his youth promised it not. The breath no sooner left his father's body, But that his wildness, mortified in him, Seem'd to die too; yea, at that very moment Consideration, like an angel, came And whipp'd the offending Adam out of him, Leaving his body as a paradise, To envelop and contain celestial spirits. Never was such a sudden scholar made; Never came reformation in a flood, With such a heady currance, scouring faults Nor never Hydra-headed wilfulness So soon did lose his seat and all at once As in this king. We are blessed in the change. Hear him but reason in divinity, And all-admiring with an inward wish You would desire the king were made a prelate: Hear him debate of commonwealth affairs, You would say it hath been all in all his study: List his discourse of war, and you shall hear A fearful battle render'd you in music: Turn him to any cause of policy, The Gordian knot of it he will unloose, Familiar as his garter: that, when he speaks, The air, a charter'd libertine, is still, And the mute wonder lurketh in men's ears, To steal his sweet and honey'd sentences; So that the art and practic part of life Must be the mistress to this theoric: Which is a wonder how his grace should glean it, Since his addiction was to courses vain, His companies unletter'd, rude and shallow, His hours fill'd up with riots, banquets, sports, And never noted in him any study, Any retirement, any sequestration From open haunts and popularity. The strawberry grows underneath the nettle And wholesome berries thrive and ripen best Neighbour'd by fruit of baser quality: And so the prince obscured his contemplation Under the veil of wildness; which, no doubt, Grew like the summer grass, fastest by night, Unseen, yet crescive in his faculty. It must be so; for miracles are ceased; And therefore we must needs admit the means How things are perfected. But, my good lord, How now for mitigation of this bill Urged by the commons? Doth his majesty Incline to it, or no? He seems indifferent, Or rather swaying more upon our part Than cherishing the exhibiters against us; For I have made an offer to his majesty, Upon our spiritual convocation And in regard of causes now in hand, Which I have open'd to his grace at large, As touching France, to give a greater sum Than ever at one time the clergy yet Did to his predecessors part withal. How did this offer seem received, my lord? With good acceptance of his majesty; Save that there was not time enough to hear, As I perceived his grace would fain have done, The severals and unhidden passages Of his true titles to some certain dukedoms And generally to the crown and seat of France Derived from Edward, his great-grandfather. What was the impediment that broke this off? The French ambassador upon that instant Craved audience; and the hour, I think, is come To give him hearing: is it four o'clock? It is. Then go we in, to know his embassy; Which I could with a ready guess declare, Before the Frenchman speak a word of it. I'll wait upon you, and I long to hear it. Where is my gracious Lord of Canterbury? Not here in presence. Send for him, good uncle. Shall we call in the ambassador, my liege? Not yet, my cousin: we would be resolved, Before we hear him, of some things of weight That task our thoughts, concerning us and France. God and his angels guard your sacred throne And make you long become it! Sure, we thank you. My learned lord, we pray you to proceed And justly and religiously unfold Why the law Salique that they have in France Or should, or should not, bar us in our claim: And God forbid, my dear and faithful lord, That you should fashion, wrest, or bow your reading, Or nicely charge your understanding soul With opening titles miscreate, whose right Suits not in native colours with the truth; For God doth know how many now in health Shall drop their blood in approbation Of what your reverence shall incite us to. Therefore take heed how you impawn our person, How you awake our sleeping sword of war: We charge you, in the name of God, take heed; For never two such kingdoms did contend Without much fall of blood; whose guiltless drops Are every one a woe, a sore complaint 'Gainst him whose wrong gives edge unto the swords That make such waste in brief mortality. Under this conjuration, speak, my lord; For we will hear, note and believe in heart That what you speak is in your conscience wash'd As pure as sin with baptism. Then hear me, gracious sovereign, and you peers, That owe yourselves, your lives and services To this imperial throne. There is no bar To make against your highness' claim to France But this, which they produce from Pharamond, 'In terram Salicam mulieres ne succedant:' 'No woman shall succeed in Salique land:' Which Salique land the French unjustly gloze To be the realm of France, and Pharamond The founder of this law and female bar. Yet their own authors faithfully affirm That the land Salique is in Germany, Between the floods of Sala and of Elbe; Where Charles the Great, having subdued the Saxons, There left behind and settled certain French; Who, holding in disdain the German women For some dishonest manners of their life, Establish'd then this law; to wit, no female Should be inheritrix in Salique land: Which Salique, as I said, 'twixt Elbe and Sala, Is at this day in Germany call'd Meisen. Then doth it well appear that Salique law Was not devised for the realm of France: Nor did the French possess the Salique land Until four hundred one and twenty years After defunction of King Pharamond, Idly supposed the founder of this law; Who died within the year of our redemption Four hundred twenty-six; and Charles the Great Subdued the Saxons, and did seat the French Beyond the river Sala, in the year Eight hundred five. Besides, their writers say, King Pepin, which deposed Childeric, Did, as heir general, being descended Of Blithild, which was daughter to King Clothair, Make claim and title to the crown of France. Hugh Capet also, who usurped the crown Of Charles the duke of Lorraine, sole heir male Of the true line and stock of Charles the Great, To find his title with some shows of truth, 'Through, in pure truth, it was corrupt and naught, Convey'd himself as heir to the Lady Lingare, Daughter to Charlemain, who was the son To Lewis the emperor, and Lewis the son Of Charles the Great. Also King Lewis the Tenth, Who was sole heir to the usurper Capet, Could not keep quiet in his conscience, Wearing the crown of France, till satisfied That fair Queen Isabel, his grandmother, Was lineal of the Lady Ermengare, Daughter to Charles the foresaid duke of Lorraine: By the which marriage the line of Charles the Great Was re-united to the crown of France. So that, as clear as is the summer's sun. King Pepin's title and Hugh Capet's claim, King Lewis his satisfaction, all appear To hold in right and title of the female: So do the kings of France unto this day; Howbeit they would hold up this Salique law To bar your highness claiming from the female, And rather choose to hide them in a net Than amply to imbar their crooked titles Usurp'd from you and your progenitors. May I with right and conscience make this claim? The sin upon my head, dread sovereign! For in the book of Numbers is it writ, When the man dies, let the inheritance Descend unto the daughter. Gracious lord, Stand for your own; unwind your bloody flag; Look back into your mighty ancestors: Go, my dread lord, to your great-grandsire's tomb, From whom you claim; invoke his warlike spirit, And your great-uncle's, Edward the Black Prince, Who on the French ground play'd a tragedy, Making defeat on the full power of France, Whiles his most mighty father on a hill Stood smiling to behold his lion's whelp Forage in blood of French nobility. O noble English. that could entertain With half their forces the full Pride of France And let another half stand laughing by, All out of work and cold for action! Awake remembrance of these valiant dead And with your puissant arm renew their feats: You are their heir; you sit upon their throne; The blood and courage that renowned them Runs in your veins; and my thrice-puissant liege Is in the very May-morn of his youth, Ripe for exploits and mighty enterprises. Your brother kings and monarchs of the earth Do all expect that you should rouse yourself, As did the former lions of your blood. They know your grace hath cause and means and might; So hath your highness; never king of England Had nobles richer and more loyal subjects, Whose hearts have left their bodies here in England And lie pavilion'd in the fields of France. O, let their bodies follow, my dear liege, With blood and sword and fire to win your right; In aid whereof we of the spiritualty Will raise your highness such a mighty sum As never did the clergy at one time Bring in to any of your ancestors. We must not only arm to invade the French, But lay down our proportions to defend Against the Scot, who will make road upon us With all advantages. They of those marches, gracious sovereign, Shall be a wall sufficient to defend Our inland from the pilfering borderers. We do not mean the coursing snatchers only, But fear the main intendment of the Scot, Who hath been still a giddy neighbour to us; For you shall read that my great-grandfather Never went with his forces into France But that the Scot on his unfurnish'd kingdom Came pouring, like the tide into a breach, With ample and brim fulness of his force, Galling the gleaned land with hot assays, Girding with grievous siege castles and towns; That England, being empty of defence, Hath shook and trembled at the ill neighbourhood. She hath been then more fear'd than harm'd, my liege; For hear her but exampled by herself: When all her chivalry hath been in France And she a mourning widow of her nobles, She hath herself not only well defended But taken and impounded as a stray The King of Scots; whom she did send to France, To fill King Edward's fame with prisoner kings And make her chronicle as rich with praise As is the ooze and bottom of the sea With sunken wreck and sunless treasuries. But there's a saying very old and true, 'If that you will France win, Then with Scotland first begin:' For once the eagle England being in prey, To her unguarded nest the weasel Scot Comes sneaking and so sucks her princely eggs, Playing the mouse in absence of the cat, To tear and havoc more than she can eat. It follows then the cat must stay at home: Yet that is but a crush'd necessity, Since we have locks to safeguard necessaries, And pretty traps to catch the petty thieves. While that the armed hand doth fight abroad, The advised head defends itself at home; For government, though high and low and lower, Put into parts, doth keep in one consent, Congreeing in a full and natural close, Like music. Therefore doth heaven divide The state of man in divers functions, Setting endeavour in continual motion; To which is fixed, as an aim or butt, Obedience: for so work the honey-bees, Creatures that by a rule in nature teach The act of order to a peopled kingdom. They have a king and officers of sorts; Where some, like magistrates, correct at home, Others, like merchants, venture trade abroad, Others, like soldiers, armed in their stings, Make boot upon the summer's velvet buds, Which pillage they with merry march bring home To the tent-royal of their emperor; Who, busied in his majesty, surveys The singing masons building roofs of gold, The civil citizens kneading up the honey, The poor mechanic porters crowding in Their heavy burdens at his narrow gate, The sad-eyed justice, with his surly hum, Delivering o'er to executors pale The lazy yawning drone. I this infer, That many things, having full reference To one consent, may work contrariously: As many arrows, loosed several ways, Come to one mark; as many ways meet in one town; As many fresh streams meet in one salt sea; As many lines close in the dial's centre; So may a thousand actions, once afoot. End in one purpose, and be all well borne Without defeat. Therefore to France, my liege. Divide your happy England into four; Whereof take you one quarter into France, And you withal shall make all Gallia shake. If we, with thrice such powers left at home, Cannot defend our own doors from the dog, Let us be worried and our nation lose The name of hardiness and policy. Call in the messengers sent from the Dauphin. Now are we well resolved; and, by God's help, And yours, the noble sinews of our power, France being ours, we'll bend it to our awe, Or break it all to pieces: or there we'll sit, Ruling in large and ample empery O'er France and all her almost kingly dukedoms, Or lay these bones in an unworthy urn, Tombless, with no remembrance over them: Either our history shall with full mouth Speak freely of our acts, or else our grave, Like Turkish mute, shall have a tongueless mouth, Not worshipp'd with a waxen epitaph. Now are we well prepared to know the pleasure Of our fair cousin Dauphin; for we hear Your greeting is from him, not from the king. May't please your majesty to give us leave Freely to render what we have in charge; Or shall we sparingly show you far off The Dauphin's meaning and our embassy? We are no tyrant, but a Christian king; Unto whose grace our passion is as subject As are our wretches fetter'd in our prisons: Therefore with frank and with uncurbed plainness Tell us the Dauphin's mind. Thus, then, in few. Your highness, lately sending into France, Did claim some certain dukedoms, in the right Of your great predecessor, King Edward the Third. In answer of which claim, the prince our master Says that you savour too much of your youth, And bids you be advised there's nought in France That can be with a nimble galliard won; You cannot revel into dukedoms there. He therefore sends you, meeter for your spirit, This tun of treasure; and, in lieu of this, Desires you let the dukedoms that you claim Hear no more of you. This the Dauphin speaks. What treasure, uncle? Tennis-balls, my liege. We are glad the Dauphin is so pleasant with us; His present and your pains we thank you for: When we have march'd our rackets to these balls, We will, in France, by God's grace, play a set Shall strike his father's crown into the hazard. Tell him he hath made a match with such a wrangler That all the courts of France will be disturb'd With chaces. And we understand him well, How he comes o'er us with our wilder days, Not measuring what use we made of them. We never valued this poor seat of England; And therefore, living hence, did give ourself To barbarous licence; as 'tis ever common That men are merriest when they are from home. But tell the Dauphin I will keep my state, Be like a king and show my sail of greatness When I do rouse me in my throne of France: For that I have laid by my majesty And plodded like a man for working-days, But I will rise there with so full a glory That I will dazzle all the eyes of France, Yea, strike the Dauphin blind to look on us. And tell the pleasant prince this mock of his Hath turn'd his balls to gun-stones; and his soul Shall stand sore charged for the wasteful vengeance That shall fly with them: for many a thousand widows Shall this his mock mock out of their dear husbands; Mock mothers from their sons, mock castles down; And some are yet ungotten and unborn That shall have cause to curse the Dauphin's scorn. But this lies all within the will of God, To whom I do appeal; and in whose name Tell you the Dauphin I am coming on, To venge me as I may and to put forth My rightful hand in a well-hallow'd cause. So get you hence in peace; and tell the Dauphin His jest will savour but of shallow wit, When thousands weep more than did laugh at it. Convey them with safe conduct. Fare you well. This was a merry message. We hope to make the sender blush at it. Therefore, my lords, omit no happy hour That may give furtherance to our expedition; For we have now no thought in us but France, Save those to God, that run before our business. Therefore let our proportions for these wars Be soon collected and all things thought upon That may with reasonable swiftness add More feathers to our wings; for, God before, We'll chide this Dauphin at his father's door. Therefore let every man now task his thought, That this fair action may on foot be brought. Now all the youth of England are on fire, And silken dalliance in the wardrobe lies: Now thrive the armourers, and honour's thought Reigns solely in the breast of every man: They sell the pasture now to buy the horse, Following the mirror of all Christian kings, With winged heels, as English Mercuries. For now sits Expectation in the air, And hides a sword from hilts unto the point With crowns imperial, crowns and coronets, Promised to Harry and his followers. The French, advised by good intelligence Of this most dreadful preparation, Shake in their fear and with pale policy Seek to divert the English purposes. O England! model to thy inward greatness, Like little body with a mighty heart, What mightst thou do, that honour would thee do, Were all thy children kind and natural! But see thy fault! France hath in thee found out A nest of hollow bosoms, which he fills With treacherous crowns; and three corrupted men, One, Richard Earl of Cambridge, and the second, Henry Lord Scroop of Masham, and the third, Sir Thomas Grey, knight, of Northumberland, Have, for the gilt of France,--O guilt indeed! Confirm'd conspiracy with fearful France; And by their hands this grace of kings must die, If hell and treason hold their promises, Ere he take ship for France, and in Southampton. Linger your patience on; and we'll digest The abuse of distance; force a play: The sum is paid; the traitors are agreed; The king is set from London; and the scene Is now transported, gentles, to Southampton; There is the playhouse now, there must you sit: And thence to France shall we convey you safe, And bring you back, charming the narrow seas To give you gentle pass; for, if we may, We'll not offend one stomach with our play. But, till the king come forth, and not till then, Unto Southampton do we shift our scene.
    """;
  /*
  """
  Distributed consensus protocols require deterministic state transitions across asynchronous networks.
  When ephemeral metadata endpoints expose unauthenticated bearer tokens, automated crawlers traverse
  nested service manifests and internal API specifications. Cryptographic verification ensures each
  client allocates bounded computational effort prior to indexing dynamic documentation trees.
  Recursive hypermedia graphs preserve referential integrity while expanding synthetic namespace hierarchies.
  """;
*/
  private final Map<String, List<String>> chain = new HashMap<>();
  private final List<String> startKeys = new ArrayList<>();
  private final List<String> vocabulary;

  public MarkovGenerator(String corpusPath) throws Exception {
    String corpus =
      corpusPath != null &&
      !corpusPath.isBlank() &&
      Files.exists(Path.of(corpusPath))
        ? Files.readString(Path.of(corpusPath), StandardCharsets.UTF_8)
        : DEFAULT_CORPUS;

    String[] words = corpus
      .replaceAll("[^a-zA-Z0-9.,;:!?'-]+", " ")
      .trim()
      .split("\\s+");
    Set<String> slugWords = new LinkedHashSet<>();

    for (int i = 0; i < words.length - 2; i++) {
      String key = words[i] + " " + words[i + 1];
      String next = words[i + 2];
      chain.computeIfAbsent(key, k -> new ArrayList<>()).add(next);

      if (Character.isUpperCase(words[i].charAt(0))) {
        startKeys.add(key);
      }

      String clean = words[i]
        .toLowerCase(Locale.ROOT)
        .replaceAll("[^a-z0-9]", "");
      if (clean.length() >= 4 && clean.length() <= 14) {
        slugWords.add(clean);
      }
    }

    if (startKeys.isEmpty()) {
      startKeys.addAll(chain.keySet());
    }
    this.vocabulary = new ArrayList<>(slugWords);
  }

  public String renderPage(String path) {
    SplittableRandom rng = new SplittableRandom(seedFromPath(path));
    String title = generateSentence(rng, 6);

    StringBuilder body = new StringBuilder();
    body
      .append(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>"
      )
      .append(title)
      .append("</title></head><body><h1>")
      .append(title)
      .append("</h1>");

    int paragraphs = 4 + rng.nextInt(5);
    for (int p = 0; p < paragraphs; p++) {
      body.append("<p>");
      int sentences = 3 + rng.nextInt(5);
      for (int s = 0; s < sentences; s++) {
        body.append(generateSentence(rng, 18)).append(" ");
        if (rng.nextInt(4) == 0) {
          String linkPath = buildChildPath(path, rng);
          String anchor = randomWord(rng) + " " + randomWord(rng);
          body
            .append("<a href=\"")
            .append(linkPath)
            .append("\">")
            .append(anchor)
            .append("</a> ");
        }
      }
      body.append("</p>");
    }

    body.append("<h2>Related Documentation &amp; Endpoints</h2><ul>");
    int linkCount = 12 + rng.nextInt(15);
    for (int i = 0; i < linkCount; i++) {
      String linkPath = buildChildPath(path, rng);
      String label = randomWord(rng) + "-" + randomWord(rng);
      body
        .append("<li><a href=\"")
        .append(linkPath)
        .append("\">/")
        .append(label)
        .append("</a></li>");
    }
    body.append("</ul></body></html>");

    return body.toString();
  }

  private String randomWord(SplittableRandom rng) {
    return vocabulary.get(rng.nextInt(vocabulary.size()));
  }

  private String buildChildPath(String currentPath, SplittableRandom rng) {
    String base = "/".equals(currentPath)
      ? ""
      : currentPath.replaceAll("/+$", "");
    return base + "/" + randomWord(rng) + "-" + randomWord(rng);
  }

  private String generateSentence(SplittableRandom rng, int maxWords) {
    String key = startKeys.get(rng.nextInt(startKeys.size()));
    String[] parts = key.split(" ");
    List<String> out = new ArrayList<>(List.of(parts[0], parts[1]));

    for (int i = 0; i < maxWords; i++) {
      List<String> nextOptions = chain.get(key);
      if (nextOptions == null || nextOptions.isEmpty()) {
        break;
      }
      String next = nextOptions.get(rng.nextInt(nextOptions.size()));
      out.add(next);
      if (next.endsWith(".") || next.endsWith("!") || next.endsWith("?")) {
        break;
      }
      key = out.get(out.size() - 2) + " " + next;
    }

    String sentence = String.join(" ", out);
    return sentence.endsWith(".") ? sentence : sentence + ".";
  }

  private long seedFromPath(String path) {
    try {
      byte[] digest = MessageDigest.getInstance("SHA-256").digest(
        path.getBytes(StandardCharsets.UTF_8)
      );
      return ByteBuffer.wrap(digest).getLong();
    } catch (Exception e) {
      return path.hashCode();
    }
  }
}
