export { FourDPad, defineFourDPad, poseFromSeed } from './fourd-pad.js';
export { createFourDClient, FourDError, b64u, fromB64u } from './client.js';
export {
  GESTURE_PREFIX, PLANES, COLORS, MARKERS, MIN_STEPS, MAX_STEPS,
  validateGesture, stepsToGesture, stepToString,
} from './gesture.js';

import { defineFourDPad } from './fourd-pad.js';

// Register <fourd-pad> as soon as the package loads in a browser.
defineFourDPad();
