# W8: the ONE parser for amounts in minor units (paisa) that arrive from outside.
#
# Kernel#Integer is far too generous for money: Integer("0x2710") == 10000,
# Integer("010000") == 4096 (octal!), Integer("0b1010") == 10, Integer("10_000") == 10000,
# Integer(" 100\n") == 100. A client (or an attacker probing parsers) that sends any of
# those would move a different amount than a human reading the request expects.
# Accepted: an Integer, or a String of plain ASCII decimal digits without sign, spaces or
# leading zeros, at most 15 digits (Rs 10 trillion - far above any limit, far below bigint).
# Everything else raises ArgumentError (the API answers 400, services refuse).
module MinorUnits
  PATTERN = /\A(?:0|[1-9][0-9]{0,14})\z/
  MAX = 999_999_999_999_999

  module_function

  def parse!(value, name = "amount")
    case value
    when Integer then return value if value.abs <= MAX
    when String then return Integer(value, 10) if value.match?(PATTERN)
    end
    raise ArgumentError, "#{name} must be a whole number of minor units: digits only, e.g. 10000 = Rs 100.00"
  end

  def valid?(value) = (parse!(value) && true rescue false)
end
