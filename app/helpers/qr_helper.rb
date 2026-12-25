module QrHelper
  # Server-side SVG QR. The QR holds a plain https link, so ANY phone camera can
  # open it (no app needed); inside the app the scanner reads the same link.
  def qr_svg(url, size: 220)
    svg = RQRCode::QRCode.new(url, level: :m).as_svg(module_size: 6, use_path: true, viewbox: true, color: "0d1530", shape_rendering: "crispEdges")
    tag.div(svg.html_safe, class: "qr", style: nil, data: { size: })   # svg is generated path data, not user text
  end
end
