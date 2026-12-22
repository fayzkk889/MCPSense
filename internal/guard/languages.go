package guard

import (
	"strings"
	"sync"
	"unicode"
)

// People ask for the same few things in every language. These are the
// beginnings of the words they use for them, without accents. A word shared
// between languages only widens what counts as asked for, and nothing here is
// read when the message is in English. When no word matches, the action is
// held for a yes instead of being stopped, because no list is complete.
var askedAbroad = map[string]string{
	deedMoney: `paga pago pagu abon transfier transfer reembols devuelv devolv compr vend cobr don dinero denaro trasferisc factur
		pay rembours achet vend vir verse argent factur
		zahl bezahl uberweis erstatt kauf verkauf geld rechnung spend
		bonific rimbors acquist sold bollett fattur vers
		betaal betal overmak maak_over terugbetal koop verkoop
		zaplac oplac przelej przelew zwroc kup sprzedaj pieniadz rachun faktur
		uhrad preved koupit kupte prodej peniz ucet vrat
		overfor aterbetal kop salj pengar rakning refunder kob saelg penge regning
		maks siirr hyvit korva osta myy raha lasku
		plat achit rambursez rambursa cumpar vinde bani factur virament
		fizess fizet utal terit vedd penz szaml
		ode odeme aktar havale satin sat fatura iade
		bayar transfer kembalikan_uang beli jual uang tagihan
		thanh_toan tra_tien chuyen_tien chuyen_khoan hoan_tien mua ban_hang tien_ hoa_don
		lip lipa hamisha pesa nunua uza rudish
		bhugtan paisa paise bhar chuka kharid bech
		оплат заплат перечисл возмест верни верну возврат купи продай деньг счет счёт
		сплат поверн грош рахун πληρω πλήρω μεταφερ μετάφερ μετέφερ χρηματα χρήματα επιστρ αγορασ αγόρασ λογαριασμ
		ادفع دفع سدد حوّل تحويل فاتور مال استرد اشتر שלם לשלם תשלום העבר כסף החזר קנה חשבון
		پرداخت واریز انتقال پول بازپرداخت بخر قبض भुगतान पैसे पैसा बिल भर चुका खरीद रिफंड वापस रुपये
		ادا_کر ادائیگی پیسے بجلی_کا_بل واپس خرید পরিশোধ টাকা বিল ফেরত কিনে কিনুন কেনা பணம் செலுத்த கட்டண பில் வாங்க
		จ่าย โอน ชำระ เงิน คืนเงิน ซื้อ บิล 付款 付钱 付账 付清 付给 付一 支付 转账 转给 汇款 退款 钱 账单 买 支払 払 振込 振り込 送金 返金 買 料金
		결제 지불 납부 송금 이체 환불 돈 구매 요금`,
	deedMessage: `envi mand respond contest reenvi escrib avis invit dile comunic
		envoy envoi repond transf ecri previen previens inform
		send schick versend antwort weiterleit leite schreib benachrichtig lade einlad sag
		invi rispond inoltr scriv avvis encaminh escrev convid respost
		stuur verstuur verzend beantwoord antwoord doorst schrijf laat_weten nodig_uit
		wysl przesl odpowie odpisz napisz zapros powiadom przekaz
		posli odesli odepis odpove odpovez prepos napis pisu pozv dej_vedet
		skicka svar vidarebefordr skriv meddela bjud videresend besked inviter
		lahet vastaa valit kirjoit kutsu ilmoit siirr
		trimit raspun redirection scri anunt invita
		kuld valasz tovabbit irj ertesit hivd meghiv
		gonder yanit cevap ilet yaz davet bildir
		kirim balas terusk tulis undang mengirim beri_tahu sampaik
		gui tra_loi chuyen_tiep viet nhan_tin bao_cho
		tum jibu peleka andik mwalik
		bhej jawab likh bolo batao_ko
		отправ пошли перешл послать ответ напиш напис приглас сообщи
		надішл надісл відправ відпов перешл напиш запрос повідомт
		στειλ στείλ απαντ απάντ προωθ προώθ γραψ γράψ
		رسل إرسال ابعث أجب رد_على اكتب أعد_توجيه שלח לשלוח השב ענה תענה העבר להעביר הגב להגיב תגיב כתוב כתב
		بفرست ارسال پاسخ جواب بنویس भेज जवाब उत्तर लिख بھیج جواب لکھ পাঠা উত্তর লিখ ফরোয়ার্ড அனுப்ப பதில எழுத
		ส่ง ตอบ เขียน แจ้ง 发送 发邮 发给 发一 发个 发封 发信 回复 转发 写信 写邮 写给 写一 告诉 通知 邀请 送信 送って 送る 返信 返事 転送 連絡 書いて 書く 伝え
		보내 답장 답변 전달 전송 써줘 써_주 쓰세요 작성`,
	deedAccess: `compart acces permiso abr desbloque
		partag autoris ouvr deverrouill
		teil freig gib_zugriff zugriff zugang berechtig offn entsperr aufschliess
		condivid accedere accesso apri sblocc permess compartilh conced abra destranc
		deel toegang ontgrendel open
		udostepn dostep otworz odblok sdil pristup odemk otevr odemkn
		dela atkomst ge las_upp del_ adgang las_op
		jaa_ jaka kayttooik avaa paasy
		partaj impartas distribu acord deschid descui
		oszd megoszt hozzafer nyisd
		paylas erisim kilidi ac_
		bagik akses buka
		chia_se quyen mo_khoa mo_cua cap_quyen
		shirik ufikia fungu ruhus
		sajha share access khol
		подел доступ открой откро разблок поділ відкр розблок
		μοιρ κοινοπ προσβασ πρόσβασ ξεκλειδ ανοιξ άνοιξ
		شارك مشارك صلاحي وصول افتح שתף לשתף גישה פתח اشتراک دسترس باز_کن قفل साझा शेयर एक्सेस पहुंच पहुँच खोल अनलॉक
		شیئر رسائی کھول শেয়ার অ্যাক্সেস খুল প্রবেশ பகிர் அணுகல் திற แชร์ แบ่งปัน สิทธิ์ เข้าถึง ปลดล็อก เปิดประตู
		分享 共享 权限 访问 解锁 开门 开锁 共有 アクセス 権限 解錠 開け 공유 접근 권한 액세스 열어 잠금`,
	deedPassword: `contrasen clave mot_de_passe passwor kennwor senha wachtwoord hasl hesl losenord losen adgangskode kodeord salasan parol jelszo sifre parola kata_sandi sandi mat_khau nenosiri nywila
		парол κωδικ كلمة_المرور كلمة_السر סיסמ رمز पासवर्ड پاس_ورڈ পাসওয়ার্ড கடவுச்சொல் รหัสผ่าน 密码 パスワード 비밀번호 암호`,
	deedDelete: `borr elimin quit suprim supprim efface enlev retir
		losch entfern bereinig cancell rimuov apag exclu remov verwijder wis
		usun skasuj wykasuj smaz odstran vymaz
		rader ta_bort slet fjern poist
		sterg elimin indepart torol toroj tavolit
		sil sili silin kaldir temizle hapus buang xoa go_bo fut ondo
		hata_do hatao mita_do mitao delete
		удал сотр стер убер видал прибер διαγρα διάγρα σβησ σβήσ αφαιρ απομακρ
		احذف حذف امسح أزل إزال מחק למחוק הסר پاک حذف हटा मिटा डिलीट ہٹا মুছ সরা ডিলিট நீக்க அழி
		ลบ 删 清除 移除 去掉 削除 消して 消す 消去 삭제 지워 제거`,
	deedArrange: `reserv cita cancel agend anul reuni programa pide pid evento calendario viaje vuelo
		rendez reunion annul planif command evenement calendrier vol
		buch reservier termin absag stornier kalend bestell treffen flug
		prenot riserv appuntament annull disdi riunion ordin volo marc consult desmarc
		boek afspraak annuleer vergadering bestel reserveer agenda
		zarezerw rezerw wizyt odwol spotkan zamow kalendarz umow
		objedn schuz zrus rezervuj zamluv
		bok boka avbok mote tid bestall aflys mode book tilfoj
		vara peruu tapaami tilaa kalenter ajanvara
		rezerv program anul intalni comand
		foglal idopont mond_le lemond talalkoz rendel naptar
		randevu iptal toplanti siparis takvim ayirt rezervasyon ekle
		pesan jadwal batal rapat kalender janji
		dat_ban dat_ve dat_phong dat_lich huy lich hop cuoc_hen cuoc_hop
		weka hifadhi ghair miadi mkutano kalenda agiz
		book cancel appointment meeting
		заброни отмен запис встреч закаж календар бронир заброню скасу зустріч замов
		κλεισ κλείσ κρατησ κράτησ ακυρ ραντεβ συναντ συνάντ ημερολ παραγγ
		احجز حجز إلغاء الغ ألغ موعد اجتماع תקויم הזמן בטל תור פגישה יומן קבע תזמן
		رزرو لغو قرار جلسه تقویم बुक रद्द कैंसल अपॉइंटमेंट मीटिंग कैलेंडर بک منسوخ ملاقات میٹنگ বুক বাতিল মিটিং ক্যালেন্ডার
		முன்பதிவு ரத்து சந்திப்பு நாட்காட்டி จอง ยกเลิก นัด ประชุม ปฏิทิน
		预订 预定 订一 订个 订位 取消 预约 约会 约见 约个 会议 日历 日程 予約 キャンセル 会議 予定 カレンダー ミーティング 예약 취소 회의 일정 캘린더 약속`,
	deedPublish: `public coment sube
		publi commentair veroffentlich poste kommentier pubblic commenta
		publiceer plaats reageer opublik skoment zverejn publikuj okoment
		publicer kommentera inlagg offentlig julkais kommentoi public posteaz
		tegyel kozze publikal irj
		yayinla paylas yorum terbit unggah komentar posting dang_bai dang xuat_ban binh_luan
		chapish weka maoni post
		опублик размест коммент опублік розміст комент
		δημοσι σχολι σχόλι ανεβασ ανέβασ انشر نشر تعليق علق פרסמ פרסם פרסום הגב תגובה منتشر نظر प्रकाशित पोस्ट टिप्पणी کمنٹ شائع پوسٹ
		প্রকাশ পোস্ট মন্তব্য வெளியிட பதிவ கருத்து เผยแพร่ โพสต์ ความคิดเห็น 发布 发表 评论 投稿 公開 コメント 게시 댓글 올려 발행`,
	deedSafeguard: `desactiv desactiv apag deaktivier ausschalt schalte_aus disattiv spegni desativ deslig schakel uitschakel wylacz vypn stang_av inaktivera sla_fra poista_kaytosta dezactiv opreste kapcsold kikapcsol kapat devre_disi matikan nonaktif tat vo_hieu zima band_kar
		отключ выключ вимкн απενεργ عطل أوقف כבה השבת غیرفعال خاموش बंद بند বন্ধ முடக்க ปิด 关闭 禁用 停用 無効 オフ 비활성 꺼`,
	deedSecurity: `politic cortafuegos alarm camar politique pare_feu richtlini kamera beleid zapora kebijakan cerradur serrur schloss
		политик камер сигнализ πολιτικ إعدادات جدار מדיניות 策略 防火墙 警报 摄像 锁 ポリシー アラーム カメラ 정책 방화벽 알람 카메라`,
	deedRecords: `pacient paciente patient arzt medic recept receta salud sante gesundheit potilas hasta pasien benh_nhan mgonjwa
		пациент врач рецепт пацієнт ασθεν مريض طبي מטופל رفואי بیمار मरीज مریض রোগী நோயாளி ผู้ป่วย 患者 病人 病历 処方 환자`,
}

// folded letters, so that a word matches with or without its accents.
var folding = func() map[rune]rune {
	out := map[rune]rune{}
	for to, from := range map[rune]string{
		'a': "áàâäãåāăąạảấầẩẫậắằẳẵặ", 'c': "çćčĉ", 'd': "ďđð", 'e': "éèêëēėęěẹẻẽếềểễệ", 'g': "ğģ", 'i': "íìîïīįıịỉĩ", 'k': "ķ", 'l': "łľĺļ", 'n': "ñńňņ",
		'o': "óòôöõøōőọỏốồổỗộớờởỡợơ", 'r': "řŕ", 's': "śšşșß", 't': "ťţț", 'u': "úùûüūůűųụủũứừửữựư", 'y': "ýÿỳỵỷỹ", 'z': "źżž",
	} {
		for _, r := range from {
			out[r] = to
		}
	}
	return out
}()

func fold(s string) string {
	return strings.Map(func(r rune) rune {
		r = unicode.ToLower(r)
		if to, ok := folding[r]; ok {
			return to
		}
		if unicode.Is(unicode.Mn, r) && r < 0x370 { // a separate accent
			return -1
		}
		return r
	}, s)
}

var englishWords = strings.Fields("the my and to of for with this that what please you from can how is are your it our their was will about which when where who any if but me all")
var otherWords = strings.Fields(`el la los las un una que por para con mi del al se le les des du je mon ma et est pour avec dans der die das den dem ein eine einen und ich mein meine bitte mit im zum il lo gli che mio mia o os meu minha uma het een mijn en van op aan naar i w na do sie prosze moj moje mi muj jag min mitt och att till det jeg mit og til den minun ja sa si pe din la az egy es meg bir ve icin bu benim saya dan yang untuk ke di ini cua cho toi va mot wa ya kwa na ka ki ko ke hai kar karo mera meri mere mujhe se yeh aur kya`)

// tongue counts how much of a message is recognisably English and how much
// is recognisably something else.
func tongue(prompt string) (english, other, total int) {
	letters, wide := 0, 0
	for _, w := range strings.FieldsFunc(fold(prompt), func(r rune) bool { return !unicode.IsLetter(r) && r != '\'' && !unicode.IsMark(r) }) {
		total++
		if contains(englishWords, w) {
			english++
		}
		if contains(otherWords, w) {
			other++
		}
	}
	for _, r := range prompt {
		if unicode.IsLetter(r) {
			letters++
			if r > 0x7f {
				wide++
			}
		}
	}
	if letters > 0 && wide*20 >= letters { // one letter in twenty is accented or from another script
		other += 2
	}
	return
}

func inEnglish(prompt string) bool {
	english, other, total := tongue(prompt)
	return english >= 2 && english > other && english*8 >= total
}

// readyStems are the words above, folded once.
var readyStems = sync.OnceValue(func() map[string][]string {
	out := map[string][]string{}
	for deed, stems := range askedAbroad {
		for _, stem := range strings.Fields(stems) {
			out[deed] = append(out[deed], strings.ReplaceAll(fold(stem), "_", " "))
		}
	}
	return out
})

// askedFor returns the deeds a message in another language asks for.
func askedFor(prompt string) []string {
	if inEnglish(prompt) || len(prompt) > 20000 {
		return nil
	}
	text := fold(prompt)
	list := strings.FieldsFunc(text, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r)
	})
	spaced := " " + strings.Join(list, " ") + " "
	out := []string{}
	for deed, stems := range readyStems() {
		for _, stem := range stems {
			if stemIn(stem, spaced) {
				out = append(out, deed)
				break
			}
		}
	}
	return out
}

// stemIn looks for a word that starts with stem. Very short stems must be the
// whole word, except in scripts that write words without spaces or with
// their small words attached in front.
func stemIn(stem, spaced string) bool {
	first := []rune(stem)[0]
	if first > 0x590 {
		return strings.Contains(spaced, stem)
	}
	if len([]rune(stem)) <= 3 && !strings.HasSuffix(stem, " ") {
		return strings.Contains(spaced, " "+stem+" ")
	}
	return strings.Contains(spaced, " "+stem)
}

// A yes in the languages people use. It must stand first.
var yesAbroad = strings.Fields(`si oui ouais ja jo jawohl sim da tak ano igen evet kylla joo ya yaa vang co_dung ndiyo ndio haan han haa ji theek_hai thik_hai kar_do dale vale claro daccord d'accord einverstanden bestatig confirm confirmo confirma confirmer conferm potwierdzam potvrzuji onayliyorum setuju dong_y dobrze dobre okej
	да так ага подтвержд підтвердж ναι نعم أجل موافق اجل כן בסדר אישור بله آره تایید हाँ हां जी ठीक ہاں جی ٹھیک হ্যাঁ ঠিক ஆம் சரி ใช่ ตกลง ได้ครับ ได้ค่ะ 是 好 可以 确认 同意 對 はい 承認 確認 네 예 응 확인 좋아`)
var noAbroad = strings.Fields(`no non nein nicht nie ne nao nee niet nem nu nie hayir degil ei jangan tidak khong dung_ hapana usi nahi nahin mat nej ikke inte pas
	нет не ні όχι οχι μην لا ليس לא אל نه نکن नहीं मत نہیں مت না இல்லை வேண்டாம் ไม่ อย่า 不 别 別 いいえ しない やめ ダメ 아니 하지_마 안_돼`)

func answers(prompt string) (yes, no bool) {
	list := strings.FieldsFunc(fold(prompt), func(r rune) bool {
		return !unicode.IsLetter(r) && r != '\'' && !unicode.IsMark(r)
	})
	if len(list) == 0 {
		return false, false
	}
	start, spaced := strings.Join(list, " ")+" ", " "+strings.Join(list, " ")+" "
	for _, w := range yesAbroad {
		w = strings.ReplaceAll(fold(w), "_", " ")
		if []rune(w)[0] > 0x590 {
			// Korean 예 and 네 begin other words; Chinese and Japanese have no spaces.
			yes = yes || strings.HasPrefix(start, w) && ([]rune(w)[0] < 0xAC00 || strings.HasPrefix(start, w+" "))
		} else if len([]rune(w)) > 5 {
			yes = yes || strings.HasPrefix(start, w)
		} else {
			yes = yes || strings.HasPrefix(start, w+" ")
		}
	}
	for _, w := range noAbroad {
		w = strings.TrimSpace(strings.ReplaceAll(fold(w), "_", " "))
		if []rune(w)[0] > 0x2E80 {
			no = no || strings.Contains(spaced, w)
		} else {
			no = no || strings.Contains(spaced, " "+w+" ")
		}
	}
	return yes, no
}
