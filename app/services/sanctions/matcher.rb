# W8 sanctions/PEP name matching (docs/upgrade/W8-parts/layers-sanctions.md).
#
# A name is compared with every listed name and alias in three steps:
#   1. normalise   NFKD + strip diacritics, lower case, punctuation -> spaces, drop honorifics
#                  (Mr, Haji, Syed, Sheikh, Mullah, Begum ...), kinship particles (bin, ibn,
#                  binte, s/o, d/o), the Arabic article (al-, el-) and legal suffixes (Ltd, LLC ...)
#   2. fold        transliteration variants of common Urdu/Arabic names collapse to one spelling:
#                  Muhammad/Mohammed/Mohd, Hussain/Hussein/Husayn, Abdul/Abdel/Abd al-, -ullah/-ulla,
#                  Yusuf/Yousef, Ahmad/Ahmed, Zia/Ziya, Qadir/Kadir (q->k, ph->f, ee->i, oo/ou->u,
#                  ei/ey->ai, o->u, e->a, y->i, doubled letters squeezed)
#   3. score       token-set similarity (order-insensitive, Jaro-Winkler per token, greedy one-to-one
#                  pairing, common tokens like "Muhammad"/"Khan" weigh less) blended 60/40 between
#                  "how much of the LISTED name is covered" and "how much of the QUERY is explained",
#                  plus a squashed whole-string Levenshtein similarity for spacing variants
#                  ("Zia ul Haq" vs "Ziaulhaq"). Best of the two.
# Secondary identifiers adjust the score: same date of birth +0.08 (same year +0.03), DOB more
# than 2 years apart -0.15; nationality overlap +0.02, no overlap -0.05.
module Sanctions
  module Matcher
    module_function

    HONORIFICS = %w[mr mrs ms miss mx dr prof professor engr eng haji hajji hajj alhaj alhajj syed sayed sayyid sayyed
                    sheikh shaikh shaykh sheik mian maulana molana maulvi moulvi mufti hafiz qari pir sardar sir madam
                    mullah mulla mohtarma begum nawab nawabzada justice retd r late hon honourable].freeze
    PARTICLES = %w[al ul ud ur un bin ibn bint binta binti bn walad a i].freeze   # (folded forms) dropped from the token set
    LEGAL = %w[ltd limited llc plc inc corp corporation co company pvt private pte gmbh sa fze fzco fzc the of and].freeze
    # Tokens most Pakistani/Arab names share - they say little about WHO someone is.
    # Tokens most Pakistani/Arab names share (given names, Khan, Shah ...) and generic business
    # words: they say little about WHO someone is, so they weigh less (stored in folded form).
    COMMON_RAW = %w[muhammad ali ahmad khan hussain hassan shah malik abd rahman ibrahim yusuf umar usman bibi noor din
                    qazi mian sahib gul raza akbar fatima ayesha tariq mehmood rafiq ghulam mustafa imtiaz kamran zia
                    rashid hamdan saif rahmat hamza bilal imran sara abdullah iqbal aslam javed nadeem shahid].freeze
    ENTITY_RAW = %w[gulf exchange trading traders relief foundation welfare shipping trust network petro money transfer
                    services international group holdings enterprises general store shop sweets house bank].freeze
    TOKEN_MIN = 0.84        # Jaro-Winkler below this = the tokens are different words

    Prepared = Data.define(:tokens, :squashed)

    def prepare(name, entity: false)
      s = name.to_s.unicode_normalize(:nfkd).gsub(/\p{Mn}/, "").downcase
      s = s.gsub(/['’`]/, "").gsub(/&/, " and ").gsub(/[^a-z0-9]+/, " ")
      raw = s.split
      # s/o, d/o, w/o (son/daughter/wife of) became "s o" etc.
      raw = raw.each_with_index.reject { |t, i| (%w[s d w].include?(t) && raw[i + 1] == "o") || (t == "o" && %w[s d w].include?(raw[i - 1]) && i.positive?) }.map(&:first)
      # runs of single letters are an abbreviation: "L.L.C." -> "llc", "G G X" -> "ggx"
      raw = raw.slice_when { |a, b| !(a.length == 1 && b.length == 1) }.map { |run| run.all? { _1.length == 1 } && run.size > 1 ? run.join : run }.flatten
      raw -= HONORIFICS
      raw -= LEGAL if entity || raw.any? { LEGAL.include?(_1) }
      raw = raw.map { fold(_1) }
      # merge "abd" + next and prev + "ulah" (Abdul Rahman = Abdulrahman, Saif Ullah = Saifullah)
      merged = []
      raw.each do |t|
        if t == "ulah" && merged.any? then merged[-1] = merged[-1] + "ulah"
        elsif merged.last == "abd" && %w[al ul].include?(t) then next   # Abd al-Rahman
        elsif merged.last == "abd" then merged[-1] = "abd" + t
        else merged << t
        end
      end
      squashed = merged.join
      tokens = merged.reject { PARTICLES.include?(_1) || _1.empty? }
      tokens = merged if tokens.empty?
      Prepared.new(tokens:, squashed:)
    end

    def fold(t)
      return "muhamad" if %w[mohd muhd md mhd].include?(t)
      return "abd" if %w[abd abdul abdel abdal abdol abdu abdal].include?(t)
      return "ulah" if %w[ullah ulla ulah ollah olla allah ulha].include?(t)
      # -ullah/-ulla/-ollah/-allah suffix (Saifullah, Rahmatullah): fold the stem, keep one spelling
      if t.length > 5 && (stem = t[/\A(.+?)(?:u|o|a)(?:llah?|lah)\z/, 1]) && stem.length >= 2
        return fold(stem) + "ulah"
      end
      t = t.sub(/\Aabd(ul|el|al|ol|u)(?=[a-z]{3})/, "abd")
      t = t.gsub("ph", "f").gsub("ck", "k").gsub("q", "k")
           .gsub("ou", "u").gsub("oo", "u").gsub("ee", "i").gsub(/e[iy]/, "ai").gsub("iya", "ia")
           .tr("o", "u").tr("e", "a").tr("y", "i")
      t = t.sub(/h\z/, "") if t.length > 3
      t.squeeze
    end

    def common = (@common ||= COMMON_RAW.map { fold(_1) }.to_set)
    def generic = (@generic ||= ENTITY_RAW.map { fold(_1) }.to_set)

    def missing_weight(t) = weight(t) < 1.0 ? weight(t) / 2 : 1.0

    def weight(t)
      if common.include?(t) then 0.4
      elsif generic.include?(t) then 0.3
      else 1.0
      end
    end

    # Score in 0..1 between two prepared names.
    def score(q, c)
      return 0.0 if q.tokens.empty? || c.tokens.empty?
      [token_set(q.tokens, c.tokens), squash_sim(q.squashed, c.squashed)].max
    end

    def token_set(qt, ct)
      pairs = qt.each_with_index.flat_map { |a, i| ct.each_with_index.map { |b, j| [jaro_winkler(a, b), i, j] } }
      used_q, used_c, matched = {}, {}, []
      pairs.sort_by { -_1[0] }.each do |sim, i, j|
        next if sim < TOKEN_MIN || used_q[i] || used_c[j]
        used_q[i] = used_c[j] = true
        matched << [sim, i, j]
      end
      # an UNMATCHED common/generic token counts even less: padding a listed name with
      # "Muhammad ... Khan" must not dilute it, and a listed "Ibrahim" missing from the query
      # says little about whether it is the same person
      mi = matched.map { _1[1] }
      mj = matched.map { _1[2] }
      cov_c = matched.sum { |sim, _, j| sim * weight(ct[j]) } / ct.each_with_index.sum { |t, j| mj.include?(j) ? weight(t) : missing_weight(t) }
      cov_q = matched.sum { |sim, i, _| sim * weight(qt[i]) } / qt.each_with_index.sum { |t, i| mi.include?(i) ? weight(t) : missing_weight(t) }
      0.6 * cov_c + 0.4 * cov_q
    end

    def squash_sim(a, b)
      return 0.0 if a.empty? || b.empty?
      1.0 - levenshtein(a, b).to_f / [a.length, b.length].max
    end

    def jaro_winkler(a, b, p: 0.1)
      return 1.0 if a == b
      la, lb = a.length, b.length
      return 0.0 if la.zero? || lb.zero?
      window = [[la, lb].max / 2 - 1, 0].max
      am = Array.new(la, false)
      bm = Array.new(lb, false)
      m = 0
      la.times do |i|
        lo = [0, i - window].max
        hi = [lb - 1, i + window].min
        (lo..hi).each do |j|
          next if bm[j] || a[i] != b[j]
          am[i] = bm[j] = true
          m += 1
          break
        end
      end
      return 0.0 if m.zero?
      t = 0
      k = 0
      la.times do |i|
        next unless am[i]
        k += 1 until bm[k]
        t += 1 if a[i] != b[k]
        k += 1
      end
      jaro = (m.to_f / la + m.to_f / lb + (m - t / 2.0) / m) / 3.0
      prefix = 0
      [4, la, lb].min.times { |i| a[i] == b[i] ? prefix += 1 : break }
      jaro + prefix * p * (1 - jaro)
    end

    def levenshtein(a, b)
      prev = (0..b.length).to_a
      a.each_char.with_index(1) do |ca, i|
        cur = [i]
        b.each_char.with_index(1) { |cb, j| cur << [prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca == cb ? 0 : 1)].min }
        prev = cur
      end
      prev.last
    end

    # DOB: Date/String/nil; listed: ["1971-03-14", "1968"]
    def dob_adjust(dob, listed)
      return 0.0 if dob.blank? || listed.blank?
      d = dob.is_a?(Date) ? dob : (Date.iso8601(dob.to_s) rescue nil)
      return 0.0 unless d
      best = listed.map do |l|
        if l.to_s.length == 4 then (d.year - l.to_i).abs <= 0 ? 0.03 : ((d.year - l.to_i).abs > 2 ? -0.15 : 0.0)
        else
          ld = Date.iso8601(l.to_s) rescue nil
          next 0.0 unless ld
          ld == d ? 0.08 : (ld.year == d.year ? 0.03 : ((ld.year - d.year).abs > 2 ? -0.15 : 0.0))
        end
      end
      best.max
    end

    def nationality_adjust(nat, listed)
      return 0.0 if nat.blank? || listed.blank?
      Array(listed).map(&:to_s).include?(nat.to_s.upcase) ? 0.02 : -0.05
    end
  end
end
