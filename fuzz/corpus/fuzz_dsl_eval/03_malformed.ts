import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({ name: "broken", steps: [step("bad", { command: 123 as any, unclosed: "
