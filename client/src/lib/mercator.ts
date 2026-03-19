// Simple Mercator projection for SVG map
const DEG2RAD = Math.PI / 180;

export function mercatorX(lng: number, width: number): number {
  return ((lng + 180) / 360) * width;
}

export function mercatorY(lat: number, height: number): number {
  const latRad = lat * DEG2RAD;
  const mercN = Math.log(Math.tan(Math.PI / 4 + latRad / 2));
  return (height / 2) - (height * mercN) / (2 * Math.PI);
}

export function project(lat: number, lng: number, width: number, height: number): [number, number] {
  return [mercatorX(lng, width), mercatorY(lat, height)];
}

// World bounds for clipping
export const WORLD_BOUNDS = {
  minLat: -60,
  maxLat: 75,
  minLng: -180,
  maxLng: 180,
};
