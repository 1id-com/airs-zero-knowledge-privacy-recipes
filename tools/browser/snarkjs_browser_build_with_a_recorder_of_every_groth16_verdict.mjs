// Development tool (not part of the released library). What the library gets when it imports "snarkjs" in the browser test (DECISIONS F66): the browser build of snarkjs itself, unchanged, with ONE
// addition: groth16.verify is wrapped so that every verdict of snarkjs is recorded. The library calls `snarkjs.groth16.verify(...)` (it looks the property up at every call); the wrapper passes the
// arguments through and returns the very answer of snarkjs, whatever it is, and keeps the answer for the page runner, which puts it into the result next to the verdict of the library. That is how
// the gate shows that a refusal with the reason proof_invalid came from the pairing check of snarkjs in the browser, and that an accepted presentation was accepted by it. (The browser build exports
// `groth16` as a frozen object, so the page cannot patch it from outside; the wrapper has to stand in front of the whole module, which is what an import map is for.)
import * as the_browser_build_of_snarkjs from "/node_modules/snarkjs/build/browser.esm.js";

export * from "/node_modules/snarkjs/build/browser.esm.js";

const verdicts_of_snarkjs_not_yet_taken_by_the_page = [];
let total_number_of_groth16_verifications_since_the_page_loaded = 0;

export const groth16 = {
  ...the_browser_build_of_snarkjs.groth16,
  async verify(...arguments_of_the_call) {
    const verdict_of_snarkjs = await the_browser_build_of_snarkjs.groth16.verify(...arguments_of_the_call);
    total_number_of_groth16_verifications_since_the_page_loaded += 1;
    verdicts_of_snarkjs_not_yet_taken_by_the_page.push(verdict_of_snarkjs);
    return verdict_of_snarkjs;
  }
};

export function take_the_verdicts_of_snarkjs_recorded_since_the_last_take() { return verdicts_of_snarkjs_not_yet_taken_by_the_page.splice(0, verdicts_of_snarkjs_not_yet_taken_by_the_page.length); }

export function read_the_total_number_of_groth16_verifications() { return total_number_of_groth16_verifications_since_the_page_loaded; }
