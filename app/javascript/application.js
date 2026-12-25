// Configure your import map in config/importmap.rb. Read more: https://github.com/rails/importmap-rails
import "@hotwired/turbo-rails"
import "controllers"

// W6 (found by the e2e run): Turbo cancels in-flight fetches (frames, prefetch) when the
// user navigates away; the cancelled promise surfaces as an unhandled "AbortError". It is
// expected and harmless - keep it out of the console/error reports, let real errors through.
window.addEventListener("unhandledrejection", (e) => { if (e.reason && e.reason.name === "AbortError") e.preventDefault() })
