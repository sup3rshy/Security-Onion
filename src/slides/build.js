// Dựng slide cho Scenario 1–7:
//   cd src/slides && npm install && npm run build      (ra file .pptx)
//   npm run pdf                                        (cần LibreOffice, ra file .pdf)
const path = require("path");
const { buildDeck } = require("./lib/deck");
const { opening, comparison } = require("./content/overview");
const s1 = require("./content/s1");
const s5 = require("./content/s5");
const s6 = require("./content/s6");
const s2 = require("./content/s2");
const s3 = require("./content/s3");
const s4 = require("./content/s4");
const s7 = require("./content/s7");

buildDeck({
  title: "Security Onion: Scenario 1-7",
  author: "NT204 nhóm 10",
  footer: "Security Onion · Scenario 1-7",
  root: path.join(__dirname, "..", ".."),
  out: path.join(__dirname, "security-onion-s1-s7.pptx"),
  scenarios: [opening, s1, s2, s3, s4, s5, s6, s7, comparison],
})
  .then((r) => console.log(`=> ${r.out} (${r.slides} slide)`))
  .catch((e) => { console.error(e); process.exit(1); });
