package analysis

import (
	"regexp"
	"strings"
	"unicode"

	"cynewsfeed/internal/model"
)

// Mention is an entity a story refers to.
type Mention struct{ Kind, Name string }

// lexicon maps a lowercase phrase (1-3 words) to the mention it implies. It
// lets trends and events work on stories that have no AI tags. Topic names
// match the labels the enrichment prompt asks for, so both sources merge.
var lexicon = map[string][]Mention{}

// acronyms are only matched in upper case ("US" the country, not "us").
var acronyms = map[string]bool{"us": true, "uk": true, "eu": true, "uae": true, "un": true}

func init() {
	add := func(kind, table string) {
		for _, line := range strings.Split(strings.TrimSpace(table), "\n") {
			name, terms, _ := strings.Cut(strings.TrimSpace(line), ":")
			for _, t := range strings.Split(terms, ",") {
				if t = strings.ToLower(strings.TrimSpace(t)); t != "" {
					lexicon[t] = append(lexicon[t], Mention{kind, name})
				}
			}
		}
	}
	add("topic", `
		ransomware: ransomware, extortion, double extortion
		phishing: phishing, spearphishing, smishing, vishing, quishing, social engineering, clickfix
		supply-chain: supply chain, malicious package, malicious packages, typosquatting, trojanized, npm packages, pypi packages
		data-breach: data breach, breach, breached, data leak, leaked data, stolen data, data theft
		zero-day: zero day, zero days, 0 day
		active-exploitation: actively exploited, active exploitation, exploited in the, exploited in attacks, under attack, known exploited, mass exploitation
		espionage: espionage, cyberespionage, spyware, surveillance, state sponsored, nation state
		ai-security: ai agent, ai agents, llm, llms, prompt injection, generative ai, genai, chatbot, deepfake, deepfakes, jailbreak
		cloud: aws, azure, google cloud, kubernetes, cloud security, misconfigured
		identity: credentials, credential, mfa, 2fa, single sign, sso, oauth, passkeys, infostealer, infostealers, account takeover
		ics-ot: ics, scada, operational technology, industrial control, plc, plcs, critical infrastructure
		mobile: android, ios, iphone, app store, google play
		privacy: privacy, gdpr, facial recognition, tracking
		policy: legislation, regulation, regulators, sanctions, sanctioned, executive order, congress, lawmakers, senate
		law-enforcement: arrested, arrests, arrest, sentenced, indicted, extradited, jailed, pleaded guilty, takedown, europol, interpol, fbi, dismantled
		ddos: ddos, denial of service, botnet, botnets
		fraud: fraud, scam, scams, scammers, money laundering
		cryptocurrency: cryptocurrency, crypto theft, bitcoin, ethereum, crypto wallet, crypto wallets, stablecoin
		disruption: outage, outages, disruption, disrupted, offline`)
	add("region", `
		United States: us, united states, american, americans, washington, white house, pentagon
		China: china, chinese, beijing
		Russia: russia, russian, russians, moscow, kremlin
		Ukraine: ukraine, ukrainian, kyiv
		North Korea: north korea, north korean, dprk, pyongyang
		South Korea: south korea, south korean, seoul
		Iran: iran, iranian, tehran
		Israel: israel, israeli
		United Kingdom: uk, united kingdom, britain, british, ncsc
		European Union: eu, european union, european commission, enisa
		Germany: germany, german, berlin
		France: france, french, paris
		Italy: italy, italian
		Spain: spain, spanish
		Portugal: portugal, portuguese
		Netherlands: netherlands, dutch
		Belgium: belgium, belgian
		Switzerland: switzerland, swiss
		Austria: austria, austrian
		Poland: poland, polish
		Czechia: czechia, czech
		Romania: romania, romanian
		Bulgaria: bulgaria, bulgarian
		Greece: greece, greek
		Hungary: hungary, hungarian
		Ireland: ireland, irish
		Sweden: sweden, swedish
		Norway: norway, norwegian
		Denmark: denmark, danish
		Finland: finland, finnish
		Estonia: estonia, estonian
		Latvia: latvia, latvian
		Lithuania: lithuania, lithuanian
		Belarus: belarus, belarusian
		Moldova: moldova, moldovan
		Turkey: turkey, türkiye, turkish
		Canada: canada, canadian
		Mexico: mexico, mexican
		Brazil: brazil, brazilian
		Argentina: argentina, argentine
		Colombia: colombia, colombian
		Chile: chile, chilean
		Venezuela: venezuela, venezuelan
		Japan: japan, japanese
		Taiwan: taiwan, taiwanese
		Hong Kong: hong kong
		India: india, indian
		Pakistan: pakistan, pakistani
		Bangladesh: bangladesh, bangladeshi
		Vietnam: vietnam, vietnamese
		Thailand: thailand, thai
		Philippines: philippines, philippine, filipino
		Indonesia: indonesia, indonesian
		Malaysia: malaysia, malaysian
		Singapore: singapore, singaporean
		Cambodia: cambodia, cambodian
		Myanmar: myanmar, burmese
		Australia: australia, australian
		New Zealand: new zealand
		Saudi Arabia: saudi arabia, saudi
		United Arab Emirates: uae, united arab emirates, dubai
		Qatar: qatar, qatari
		Iraq: iraq, iraqi
		Syria: syria, syrian
		Lebanon: lebanon, lebanese
		Egypt: egypt, egyptian
		Nigeria: nigeria, nigerian
		Kenya: kenya, kenyan
		South Africa: south africa, south african
		Morocco: morocco, moroccan
		Kazakhstan: kazakhstan, kazakh`)
	add("sector", `
		Healthcare: hospital, hospitals, healthcare, health care, patients, medical, pharmaceutical, health data
		Finance: bank, banks, banking, lender, lenders, financial firm, financial sector, financial services, financial institutions, insurer, fintech, payment processor
		Government: government, governments, federal agencies, government agencies, ministry, municipal, state department
		Energy: energy, power grid, electricity, oil, pipeline operator, gas station, nuclear, utilities
		Water: water system, water systems, water utility, water utilities, wastewater
		Telecom: telecom, telecoms, telecommunications, carrier, carriers, mobile operator
		Education: university, universities, school, schools, students, higher education
		Transport: airline, airlines, airport, airports, aviation, railway, shipping, logistics, automotive
		Retail: retailer, retailers, retail, ecommerce, supermarket, e commerce
		Manufacturing: manufacturer, manufacturers, manufacturing, semiconductor, factory
		Defense: defense contractor, defense contractors, military, defence, nato, armed forces
		Media & gaming: gaming, video game, journalists, broadcaster, newspaper`)
	add("vendor", `
		Microsoft: microsoft, windows, exchange server, sharepoint
		Google: google, chrome
		Apple: apple
		Amazon: amazon, aws
		Meta: meta, facebook, whatsapp, instagram
		Cisco: cisco
		Fortinet: fortinet, fortigate, fortios
		Ivanti: ivanti
		Citrix: citrix, netscaler
		VMware: vmware, esxi
		Oracle: oracle
		SAP: sap
		Adobe: adobe
		SonicWall: sonicwall
		Barracuda: barracuda
		Juniper: juniper
		F5: f5
		Atlassian: atlassian, jira, confluence
		GitHub: github
		GitLab: gitlab
		OpenAI: openai, chatgpt
		Anthropic: anthropic
		NVIDIA: nvidia
		Salesforce: salesforce
		Okta: okta
		1Password: 1password
		Linux: linux, linux kernel
		Apache: apache
		Drupal: drupal
		Palo Alto Networks: palo alto networks, pan os
		WordPress: wordpress
		Progress: moveit
		Siemens: siemens
		Schneider Electric: schneider electric
		Rockwell Automation: rockwell
		Samsung: samsung
		Telegram: telegram`)
	add("actor", `
		Lazarus Group: lazarus
		Scattered Spider: scattered spider
		ShinyHunters: shinyhunters
		Fancy Bear: fancy bear, apt28
		Cozy Bear: cozy bear, apt29
		Sandworm: sandworm
		Turla: turla
		Kimsuky: kimsuky
		MuddyWater: muddywater
		Charming Kitten: charming kitten
		Gamaredon: gamaredon
		Mustang Panda: mustang panda
		NSO Group: nso group
		Candiru: candiru`)
	add("malware", `
		LockBit: lockbit
		Akira: akira
		Qilin: qilin
		Cl0p: cl0p, clop
		BlackCat: blackcat, alphv
		RansomHub: ransomhub
		Medusa: medusa
		DragonForce: dragonforce
		Cobalt Strike: cobalt strike
		Lumma: lumma
		RedLine: redline
		Vidar: vidar
		AsyncRAT: asyncrat
		Remcos: remcos
		Mirai: mirai
		Pegasus: pegasus
		Shai-Hulud: shai hulud`)
}

var (
	tokenRe = regexp.MustCompile(`[\p{L}\p{N}]+`)
	// Vendor naming schemes: APT41, UNC3886, Storm-1234, Volt Typhoon, VAPOR PANDA.
	actorRe = regexp.MustCompile(`\b(?:APT-?\d{1,3}|UNC\d{3,5}|UAT-\d{3,5}|TA\d{3,4}|FIN\d{1,2}|Storm-\d{3,4}|[A-Z][a-z]+ (?:Typhoon|Blizzard|Sandstorm|Sleet|Tempest)|[A-Z]{3,} (?:PANDA|BEAR|KITTEN|CHOLLIMA|SPIDER|JACKAL))\b`)
	// A capitalised run after a lowercase word, i.e. a proper noun in prose
	// rather than a sentence start.
	nameRe = regexp.MustCompile(`\p{Ll},? ((?:\p{Lu}[\p{L}\p{N}]+)(?: \p{Lu}[\p{L}\p{N}]+){0,2})`)
)

var nameStop = map[string]bool{}

func init() {
	for _, w := range strings.Fields(`january february march april may june july august september october november december
		monday tuesday wednesday thursday friday saturday sunday internet cyber security cybersecurity infrastructure agency
		cisa kev cve cves cvss nvd api apis http https url html json pdf sql rce xss vpn dns cpu gpu ceo ciso cisos cto
		the this that read more new blog podcast research report team center group inc ltd corp llc update server web
		audio intelligence backup department instance justice technology business solution solutions product service services
		vulnerability vulnerabilities attack attacks known exploited catalog advisory summary successful view csaf
		english christmas european west east north south asia europe africa america`) {
		nameStop[w] = true
	}
}

func itemText(it model.Item) string {
	return strings.ReplaceAll(it.Title+". "+it.Snippet+" "+it.TLDR, "U.S.", "US")
}

func titleCase(s string) string {
	if s != strings.ToUpper(s) || !strings.Contains(s, " ") {
		return s
	}
	ws := strings.Fields(strings.ToLower(s))
	for i, w := range ws {
		r := []rune(w)
		r[0] = unicode.ToUpper(r[0])
		ws[i] = string(r)
	}
	return strings.Join(ws, " ")
}

// Mentions lists what a story is about: its stored tags plus topics, places,
// sectors, vendors, actors and other names found in its text. No AI involved.
func Mentions(it model.Item) []Mention {
	var out []Mention
	seen := map[string]bool{}
	add := func(kind, name string) {
		k := kind + "|" + strings.ToLower(name)
		if name != "" && !seen[k] {
			seen[k] = true
			out = append(out, Mention{kind, name})
		}
	}
	t := it.Tags
	for _, g := range []struct {
		kind string
		vals []string
	}{{"cve", t.CVEs}, {"actor", t.ThreatActors}, {"malware", t.Malware}, {"vendor", t.Vendors}, {"product", t.Products}, {"topic", t.Topics}, {"owasp", t.OwaspLLM}} {
		for _, v := range g.vals {
			add(g.kind, v)
		}
	}
	for _, v := range t.Attack {
		add("attack", v.ID)
	}

	text := itemText(it)
	toks := tokenRe.FindAllString(text, -1)
	feed := strings.ToLower(it.FeedName)
	for i := range toks {
		phrase := ""
		for n := 0; n < 3 && i+n < len(toks); n++ {
			if n > 0 {
				phrase += " "
			}
			phrase += strings.ToLower(toks[i+n])
			if n == 0 && acronyms[phrase] && toks[i] != strings.ToUpper(toks[i]) {
				continue
			}
			for _, m := range lexicon[phrase] {
				// Vendors are always "mentioned" on their own blog.
				if m.Kind == "vendor" && strings.Contains(feed, strings.ToLower(m.Name)) {
					continue
				}
				add(m.Kind, m.Name)
			}
		}
	}
	for _, a := range actorRe.FindAllString(text, -1) {
		if ms := lexicon[strings.ToLower(a)]; len(ms) > 0 {
			add(ms[0].Kind, ms[0].Name)
			continue
		}
		add("actor", titleCase(a))
	}
	for _, m := range nameRe.FindAllStringSubmatch(it.Snippet+" "+it.TLDR, -1) {
		name := m[1]
		l := strings.ToLower(name)
		known := len(lexicon[l]) > 0 || strings.Contains(feed, l)
		for _, w := range strings.Fields(l) {
			known = known || nameStop[w] || len(lexicon[w]) > 0
		}
		for _, k := range []string{"actor", "malware", "vendor", "product"} {
			known = known || seen[k+"|"+l]
		}
		if !known && len([]rune(name)) >= 4 {
			add("name", name)
		}
	}
	return out
}
