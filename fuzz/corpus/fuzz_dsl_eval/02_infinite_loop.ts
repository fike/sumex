import { definePipeline, step } from "@sumex/sdk";
let i = 0;
export default definePipeline({
  name: "seed-loop",
  steps: [step("spin", { command: ["echo", String((() => { while (i < 1e9) { i++; } return i; })())] })],
});
