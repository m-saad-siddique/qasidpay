# The sandbox watchlist (config/sanctions/sandbox_list.yml), parsed once per file version and
# kept in memory with every name/alias already normalised (Sanctions::Matcher.prepare).
module Sanctions
  module List
    PATH = Rails.root.join("config/sanctions/sandbox_list.yml")
    Name = Data.define(:entry, :text, :quality, :prepared)
    Entry = Data.define(:uid, :list, :type, :name, :dob, :nationality, :program, :pep)

    module_function

    def version = data[:version]
    def entries = data[:entries]
    def names = data[:names]

    def data
      mtime = File.mtime(PATH)
      return @data if @data && @mtime == mtime
      raw = YAML.safe_load_file(PATH, permitted_classes: [])
      entries = raw.fetch("entries").map do |e|
        Entry.new(uid: e.fetch("uid"), list: e.fetch("list"), type: e.fetch("type"), name: e.fetch("name"),
                  dob: Array(e["dob"]).map(&:to_s), nationality: Array(e["nationality"]).map(&:to_s),
                  program: e["program"], pep: e["pep"] == true)
      end
      names = entries.zip(raw["entries"]).flat_map do |entry, e|
        ent = entry.type == "entity"
        [Name.new(entry:, text: entry.name, quality: "primary", prepared: Matcher.prepare(entry.name, entity: ent))] +
          Array(e["aliases"]).map { |a| Name.new(entry:, text: a.fetch("name"), quality: a.fetch("quality", "strong"), prepared: Matcher.prepare(a.fetch("name"), entity: ent)) }
      end
      @mtime = mtime
      @data = { version: raw.fetch("version").to_s, entries:, names: }
    end
  end
end
