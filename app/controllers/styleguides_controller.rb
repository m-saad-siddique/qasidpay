# W5: living design-system page (tokens, icons, components). QasidPay only ever runs as a
# sandbox build; set QASIDPAY_STYLEGUIDE=off to hide it.
class StyleguidesController < ApplicationController
  def show
    head :not_found if ENV["QASIDPAY_STYLEGUIDE"] == "off"
  end
end
