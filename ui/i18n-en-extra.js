'use strict';
// English for strings added after i18n-en.js was built (settings page, folder chooser, own window). Merged into
// window.KG_EN before i18n.js runs.
(function () {
  const D = window.KG_EN || (window.KG_EN = { exact: {}, patterns: [] });
  Object.assign(D.exact, {
    'اختار فولدر': 'Choose a folder', 'اختار ملف': 'Choose a file',
    'أو دوس كليك يمين على أي ملف أو فولدر في الويندوز واختار': 'or right-click any file or folder in Windows and choose',
    'اختار البرنامج واستثنيه': 'Choose a program to exclude',
    'استثني بس اللي إنت متأكد منه: الاستثناء بيخلي K Guard يغمّض عينه عنه.': 'Only exclude what you are sure about: an exception makes K Guard look away.',
    'أي إعداد بيقوّي الحماية بيتحفظ على طول. أي إعداد بيضعّفها بيطلب موافقة مدير الجهاز، عشان مفيش برنامج خبيث يقدر يغيّره من وراك.': 'Settings that make protection stronger are saved right away. Anything that weakens it asks for administrator approval, so no malware can change it behind your back.',
    'عام': 'General', 'الفحص والتحديثات': 'Scans and updates', 'الفولدرات': 'Folders', 'السجل والبيانات': 'Log and data', 'عن K Guard': 'About K Guard',
    'اللغة': 'Language', 'لغة البرنامج كله.': 'The language of the whole app.', 'العربية': 'العربية',
    'غامق، فاتح، أو زي ويندوز.': 'Dark, light, or match Windows.', 'اللون الأساسي للبرنامج.': 'The main colour of the app.',
    'الإشعارات': 'Notifications',
    '"الخطير بس": إشعار لما يتوقف هجوم أو سرقة أو يتلقى فيروس. الباقي بيتسجل في السجل من غير ما يقاطعك.': '"Dangerous only": a notification when an attack or theft is stopped or malware is found. Everything else goes to the log without interrupting you.',
    'كل التنبيهات': 'All alerts', 'الخطير بس': 'Dangerous only',
    'صارم: بيجمّد البرامج المشبوهة ويسألك، ويقتل الهجمات المؤكدة فورًا (موصى به). مراقبة بس: بيسجّل من غير ما يمنع، ومحتاج موافقة مدير.': 'Strict: freezes suspicious programs and asks you, and kills confirmed attacks at once (recommended). Monitor only: logs without blocking, and needs administrator approval.',
    'البرنامج المشبوه بيفضل متجمّد مستني ردك المدة دي، وبعدها بيتقفل.': 'A suspicious program stays frozen this long waiting for your answer, then it is closed.',
    'دقيقة': '1 minute', 'دقيقتين': '2 minutes', '5 دقايق': '5 minutes',
    'كل حارس لوحده': 'Each guard', 'إعدادات واستثناءات كل حارس.': 'Settings and exceptions of every guard.', 'افتح الحرّاس': 'Open guards',
    'البرامج والملفات اللي إنت قلت لـ K Guard يسيبها.': 'Programs and files you told K Guard to leave alone.', 'افتح الاستثناءات': 'Open exceptions',
    'الحماية الكاملة من ويندوز': 'Full Windows protection', 'قواعد ASR والحماية من الفدية وحماية الشبكة وDNS المشفّر.': 'ASR rules, ransomware protection, network protection and encrypted DNS.', 'شغّلها تاني': 'Apply again',
    'فحص سريع مجدول': 'Scheduled quick scan', 'Defender بيعمل فحص سريع لوحده. مش بيشتغل وانت بتلعب.': 'Defender runs a quick scan by itself. Never while you are gaming.',
    'كل يوم': 'Daily', 'كل أسبوع': 'Weekly', 'الساعة': 'Time', 'الفحص المجدول بيبدأ من الساعة دي.': 'The scheduled scan starts from this time.',
    '12 بالليل': '12 am', '2 الفجر': '2 am', '4 الفجر': '4 am', '9 الصبح': '9 am', '12 الضهر': '12 pm', '2 العصر': '2 pm', '6 المغرب': '6 pm', '9 بالليل': '9 pm',
    'فحص الفلاشات بـ Defender': 'Scan USB drives with Defender', 'فحص كامل لأي فلاشة أول ما تدخل.': 'A full scan of any USB drive the moment it is plugged in.',
    'يدوّر على تحديثات لوحده مرتين في اليوم. التحديث نفسه بيحصل بس لما تدوس.': 'Checks for updates twice a day. Updating only happens when you click.',
    'آخر فحص مجدول': 'Last scheduled scan', 'صفحة الفحص': 'Scan page', 'الفحص المجدول مقفول': 'Scheduled scan is off',
    'محمية من الفدية': 'Protected from ransomware', 'اختار فولدر واحميه': 'Choose a folder to protect', 'تنزيلات بتتراقب': 'Watched download folders',
    'التفاصيل والشيل': 'Details and removal', 'شيل الحماية عن فولدر، وشوف البرامج المسموح لها.': 'Remove protection from a folder, and see the allowed programs.',
    'وانت بتلعب أو بتتفرج على حاجة شاشة كاملة، K Guard مش بيطلّعلك أي شباك. الحماية شغالة زي ما هي: أي هجوم بيتوقف، وأي برنامج محتاج قرار بيتمنع لحد ما تخلّص. لما تقفل اللعبة بيوصلك إشعار واحد بكل اللي حصل. وكمان الفحص المجدول وتحديثات البرامج بيستنوا لحد ما تخلّص.': 'While you play or watch something full screen, K Guard shows no windows. Protection keeps working: attacks are stopped, and any program that needs a decision is blocked until you finish. When the game closes you get one notification with everything that happened. Scheduled scans and update checks wait too.',
    'يشتغل لوحده': 'Turn on automatically', 'شغّله دلوقتي': 'Turn on now', 'لو اللعبة مش شاشة كاملة.': 'If the game is not full screen.',
    'صدّر السجل': 'Export the log', 'ملف فيه كل اللي K Guard شافه وعمله، لو حد بيساعدك يحتاج يشوفه.': 'A file with everything K Guard saw and did, for someone helping you.', 'صدّر': 'Export',
    'الملفات المعزولة': 'Quarantined files', 'الملفات الخطيرة اللي اتنقلت لمكان آمن.': 'Dangerous files moved to a safe place.',
    'نسخ برامج اتشالت': 'Removed programs backups', 'نسخ احتياطية من بواقي البرامج اللي شلتها بأداة الإزالة.': 'Backups of leftovers removed with the uninstaller.',
    'إزاي بيشتغل': 'How it works',
    'K Guard بيشتغل فوق Microsoft Defender: Defender هو المضاد للفيروسات، وK Guard بيشغّل أقوى أسلحته المقفولة، وبيمسك اللي Defender بيفوّته (برامج سرقة الباسوردات، الكراكات الملغمة، تسريب البيانات)، وبيحميك من الغلطة قبل ما تحصل.': 'K Guard works on top of Microsoft Defender: Defender is the antivirus, K Guard switches on its strongest hidden defences, catches what Defender misses (password stealers, booby-trapped cracks, data leaks) and stops mistakes before they happen.',
    'بيرجّع إعدادات Defender وويندوز زي ما كانت قبل K Guard (محتاج موافقة مدير).': 'Restores Defender and Windows settings to how they were before K Guard (needs administrator approval).',
    'ما اتحفظش': 'Not saved', 'اختار الفولدر اللي عاوز تحميه من الفدية': 'Choose the folder to protect from ransomware',
    'ده فولدر نظام أو درايف كامل، حمايته بتوقف البرامج نفسها': 'That is a system folder or a whole drive; protecting it would stop programs themselves',
    'ما اتحماش': 'Not protected', 'اختار فولدر تنزيلات K Guard يراقبه': 'Choose a download folder for K Guard to watch', 'ما اتصدرش': 'Not exported',
    'مفيش لسه.': 'None yet.', 'شغّلها': 'Turn on', 'بيحمّل...': 'Loading...', 'مفيش استثناءات. ده الأحسن.': 'No exceptions. That is best.', 'التفاصيل': 'Details',
    'اختار البرنامج': 'Choose the program', 'اختار البرنامج أو الملف': 'Choose the program or file', 'فيه شباك اختيار مفتوح بالفعل': 'A chooser window is already open',
    'ما قدرتش أفتح شباك الاختيار': 'Could not open the chooser', 'مفيش.': 'None.', 'ساعة': '1 hour', '3 ساعات': '3 hours', 'اقفله': 'Turn off',
    'K Guard بيشيل الاستثناءات المشبوهة لوحده. شيل الباقي من Windows Security لو مش محتاجه.': 'K Guard removes suspicious exclusions by itself. Remove the rest in Windows Security if you do not need them.',
    'الفولدرات المراقبة': 'Watched folders', 'وضع الحماية': 'Protection mode', 'وقت القرار': 'Decision time',
    'محميين دايمًا من ويندوز': 'Always protected by Windows', 'فولدرات إنت ضفتها': 'Folders you added', 'شيل الحماية': 'Remove protection',
    'برامج مسموح لها تعدّل الفولدرات المحمية': 'Programs allowed to change protected folders', 'لو برنامج سليم اتمنع': 'If a safe program is blocked',
    'اختار برنامج تستثنيه': 'Choose a program to exclude', 'اختار فولدر واحميه ': 'Choose a folder to protect',
    'الفولدر بقى محمي من الفدية': 'The folder is now protected from ransomware', 'الفولدر بقى متراقب': 'The folder is now watched', 'اتحفظ': 'Saved'
  });
  Object.assign(D.exact, {
    'كل باسورد كان في كروم وقت السرقة لازم يتغيّر مرة. ابدأ بالمهمين: الإيميل، وبعده السوشيال، وبعده البنوك.': 'Every password that was in Chrome at the time of the theft must be changed once. Start with the important ones: e-mail, then social media, then banks.',
    'حساب مهم: غيّره الأول': 'Important account: change it first', 'غيّره': 'Change it', 'غيّره تاني': 'Change again',
    'غيّر الباسورد في 4 خطوات': 'Change the password in 4 steps', 'افتح صفحة التغيير': 'Open the change page',
    'بتفتح في المتصفح. لو طلبت تسجيل دخول، سجّل الأول.': 'It opens in your browser. If it asks you to sign in, sign in first.',
    'انسخ الباسورد القديم': 'Copy the old password', 'والزقه في خانة الباسورد الحالي.': 'and paste it in the current password box.',
    'انسخ الباسورد الجديد': 'Copy the new password', 'والزقه في خانة الجديد (ومرة كمان للتأكيد).': 'and paste it in the new password box (and again to confirm).',
    'اتغيّر في الموقع، احفظه في الخزنة': 'Changed on the site: save it in the vault',
    'الحافظة بتتمسح لوحدها بعد 30 ثانية. ماتدوسش "احفظه" غير لما الموقع يقولك إن الباسورد اتغيّر.': 'The clipboard clears itself after 30 seconds. Only press "save" after the site confirms the password was changed.',
    'كل الباسوردات اتغيّرت. برافو.': 'Every password has been changed. Well done.', 'الباسورد الجديد اتنسخ': 'New password copied'
  });
  // Most specific first: patterns are tried in order.
  D.patterns.unshift(
    ['^اتغيّر (\\d+) من (\\d+)$', '$1 of $2 changed'],
    ['^محتاج يتغيّر \\((\\d+)\\)$', 'To change ($1)'],
    ['^اتغيّر \\((\\d+)\\)$', 'Changed ($1)'],
    ['^اتغيّر (.+)$', 'Changed $1'],
    ['^(.+): الباسورد الجديد اتحفظ في الخزنة$', '$1: new password saved in the vault'],
    ['^نسخة (.+) • شغال من (.+)$', 'Version $1 • running since $2'],
    ['^نسخة (.+)$', 'Version $1'],
    ['^آخر مرة (.+)$', 'Last run $1'],
    ['^أول مرة: النهارده من (.+)$', 'First run: today from $1'],
    ['^اتصدّر (\\d+) حدث$', 'Exported $1 events'],
    ['^بيراقب (\\d+) فولدر$', 'Watching $1 folder(s)']
  );
  // Joined labels: "<title> — program.exe" and "Chrome • 1.2 • <state>". Arabic parts are looked up one by one.
  Object.assign(D.exact, { 'متوقفة': 'disabled', 'إنت قلت إنها بتاعتك': 'you said it is yours', 'رجع من العزل': 'restored from quarantine', 'فتحتله النت': 'you unblocked it' });
  // Last resort (tried after every other rule): each piece is looked up on its own by i18n.js.
  D.patterns.push(
    ['^(.+?) — ([^\\u0600-\\u06FF]+)$', '$1 — $2'],
    ['^(.+?) • (.+?) • (.+?) • (.+)$', '$1 • $2 • $3 • $4'],
    ['^(.+?) • (.+?) • (.+)$', '$1 • $2 • $3'],
    ['^(.+?) • (.+)$', '$1 • $2']
  );
})();
