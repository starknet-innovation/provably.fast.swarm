// The home page's motion, bundled into assets/motion-runtime.js by scripts/build.mjs.
// anime.js choreographs: the headline splits into letters, the contributions chart
// draws itself in time order, How it works builds as it scrolls, the agent brief decodes. The headline runs on WAAPI so it
// stays smooth while the page is still busy loading. NumberFlow rolls the record
// figures to their values. v2.js treats the whole runtime as optional.
import { animate, createDrawable, createTimeline, scrambleText, set, splitText, spring, stagger, waapi } from "animejs";
import NumberFlow, { define } from "number-flow";

define("number-flow", NumberFlow);

export { animate, createDrawable, createTimeline, scrambleText, set, splitText, spring, stagger, waapi };
