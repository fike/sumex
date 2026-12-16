import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "seed-valid",
  steps: [step("check", { command: ["cargo", "check"] })],
});
