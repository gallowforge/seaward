# Seaward identity

**One idea:** a sea chart of one machine's approaches: which ports can really be reached from outside, and the rule that decides each one.

## The product

- **Look:** a chart. Open water on the left, the shoreline where the firewall stands, the machine as land on the right, and every port a lane drawn in from the sea. Paper and ink by day (`#f8f6ef`, `#16212b`), deep water by night (`#0a141f`).
- **Colour, 60/30/10:** paper or water dominant, ink for everything you read, and the chart's two tints: buff for land (`#f1e8cb`, at night `#23211a`) and shallow-water blue with one contour line (`#cfe5f1` and `#7fb0cc`, at night `#10304a` and `#2f6688`). One overprint magenta (`#c2136b` by day, `#ff4f9b` by night) that is never used for anything but "the firewall tool's list says otherwise".
- **Type:** Instrument Sans for everything you read: narrowed and semibold in the verdict, italic for the sea and for port numbers, which are set the way a chart sets a depth. Spline Sans Mono for whatever came from the machine: rules, addresses, commands.
- **Voice:** plain and counted, the way a pilot reads a chart aloud. It says what is reachable and what the firewall tool believes, and it says so when it cannot know: "7 ports can be reached from outside. ufw allows only 4 of them.", "Reachable from the internet. ufw does not allow it.", "The firewall rules could not be read, so nothing is decided.", "The kernel shows them to root only. Run it again with sudo."
- **Signature details:**
  - The headline is a sentence that counts, and the half of it the firewall tool would not agree with is overprinted in magenta.
  - One lane for each port, drawn by what happens to a packet: a full line when anyone can reach it, a broken one when only some senders can, a dotted one when it is not decided, a bar where the firewall stops it, and a short lane on land for a port that listens on this machine only.
  - Open a lane and its passage is drawn as an inset plan: the packet's way through the machine, step by step, with every rule quoted as the machine holds it.
  - The cartouche names the chart, "Approaches to" and the host, and the fine print sits in the lower margin: the caution, the firewall tool's own list, the symbols in use.
  - What could not be read is hatched in heavy ink. It is never drawn as closed.
  - The mark: one lane through a gap in the shoreline, ending at a berth.

## The README images

- **Straight captures:** every picture is the running demo, photographed as it is: the page reading one of the sample machines, in its night theme for GitHub's dark page and its day theme for the white one. Nothing is staged, lifted out or drawn on top, so what a visitor sees in the README is what the page shows when they open it.
- **Frame:** corners rounded by 10 px, one hairline around the picture (`#30363d` on dark, `#d0d7de` on light), transparent outside it. Twice the pixels of the size they are shown at, saved as lossless WebP.
- **What is shown:** the verdict of the sample server `shop-1`, its chart, the passage of one packet to port 5432, the same server read without root, and the gateway `edge-1`. Terminal sessions are not pictures: they stand in the README as text, copied from what the command printed.
- **Motion:** none. The page's own animation is switched off for the camera, so every build photographs the same settled page.
- **Source:** `make shots` builds the binary and the demo, serves `pages/` on this machine only and runs `docs/readme/src/shots.mjs`, which opens the page in a headless Chromium, chooses the sample, opens the lane, takes each picture and frames it with ImageMagick. A console error on the page fails the build. `social.png` is the plate for the repository's social preview and for the demo's link card: the mark, the name, the promise and a straight capture of the verdict.
