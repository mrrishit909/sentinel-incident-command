// The product's view states as a deterministic machine (packages/motion). The store asks the machine which view follows an
// event; the scene then animates toward the camera/layer targets of that view. Reduced motion changes how fast, never where.
import { transition, type MachineDef } from "@sentinel/motion";

export type View = "intro0" | "intro1" | "intro2" | "intro3" | "explore" | "investigating" | "review" | "approved";
export type JourneyEvent = { type: "CHAPTER"; n: number } | { type: "ENTER" } | { type: "RUN" } | { type: "DONE" } | { type: "APPROVE" } | { type: "RESET" };

const intro = (n: number): View => (["intro0", "intro1", "intro2", "intro3"] as const)[Math.max(0, Math.min(3, n))];
const introState = { on: { CHAPTER: (e: { n: number }) => intro(e.n), ENTER: "explore" as View, RUN: "investigating" as View } };

export const journey: MachineDef<View, JourneyEvent> = {
  initial: "intro0",
  states: {
    intro0: introState, intro1: introState, intro2: introState, intro3: introState,
    explore: { on: { RUN: "investigating", CHAPTER: (e) => intro(e.n) } },
    investigating: { on: { DONE: "review", RESET: "explore" } },
    review: { on: { APPROVE: "approved", RUN: "investigating", RESET: "explore" } },
    approved: { on: { RUN: "investigating", RESET: "explore" } },
  },
};
export const next = (v: View, e: JourneyEvent) => transition(journey, v, e);
export const isIntro = (v: View) => v.startsWith("intro");

/** Camera layer per view / focus: 0 organization overview, 1 identity, 2 endpoint, 3 cloud, 4 network (see Scene). */
export const LAYERS = ["Organization", "Users & mail", "Endpoints & processes", "Cloud identities & storage", "Domains & addresses"] as const;
