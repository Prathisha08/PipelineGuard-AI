import React, { useEffect, useRef } from 'react';

export const HeroCanvas: React.FC = () => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let animationFrameId: number;
    let width = (canvas.width = canvas.parentElement?.clientWidth || 600);
    let height = (canvas.height = canvas.parentElement?.clientHeight || 560);

    const handleResize = () => {
      if (!canvas.parentElement) return;
      width = canvas.width = canvas.parentElement.clientWidth;
      height = canvas.height = canvas.parentElement.clientHeight;
    };
    window.addEventListener('resize', handleResize);

    // Particles
    const particleCount = 60;
    const particles = Array.from({ length: particleCount }, () => ({
      x: Math.random() * width,
      y: Math.random() * height,
      vx: (Math.random() - 0.5) * 0.6,
      vy: (Math.random() - 0.5) * 0.6,
      radius: Math.random() * 2 + 1,
      color: Math.random() > 0.5 ? '#00BFFF' : '#3478FF',
      alpha: Math.random() * 0.7 + 0.2,
    }));

    // Circuit nodes
    const circuitPoints: { x: number; y: number; length: number; angle: number; progress: number }[] = [];
    for (let i = 0; i < 8; i++) {
      const angle = (i / 8) * Math.PI * 2;
      circuitPoints.push({
        x: Math.cos(angle) * 160,
        y: Math.sin(angle) * 120,
        length: 80 + Math.random() * 60,
        angle: angle + (Math.random() - 0.5) * 0.3,
        progress: Math.random(),
      });
    }

    let time = 0;

    const render = () => {
      time += 0.02;
      ctx.clearRect(0, 0, width, height);

      const cx = width / 2;
      const cy = height / 2;

      // Deep glowing background radial gradients
      const radialGrad = ctx.createRadialGradient(cx, cy, 30, cx, cy, 260);
      radialGrad.addColorStop(0, 'rgba(52, 120, 255, 0.18)');
      radialGrad.addColorStop(0.5, 'rgba(118, 85, 255, 0.08)');
      radialGrad.addColorStop(1, 'rgba(8, 11, 32, 0)');
      ctx.fillStyle = radialGrad;
      ctx.fillRect(0, 0, width, height);

      // Render floating particles
      particles.forEach((p) => {
        p.x += p.vx;
        p.y += p.vy;
        if (p.x < 0) p.x = width;
        if (p.x > width) p.x = 0;
        if (p.y < 0) p.y = height;
        if (p.y > height) p.y = 0;

        ctx.beginPath();
        ctx.arc(p.x, p.y, p.radius, 0, Math.PI * 2);
        ctx.fillStyle = p.color;
        ctx.globalAlpha = p.alpha * (0.6 + 0.4 * Math.sin(time * 2 + p.x));
        ctx.shadowBlur = 10;
        ctx.shadowColor = p.color;
        ctx.fill();
        ctx.shadowBlur = 0;
      });

      // Render Circuit Pathways extending outwards
      ctx.globalAlpha = 1;
      circuitPoints.forEach((cp, idx) => {
        const startX = cx + cp.x;
        const startY = cy + cp.y;
        const midX = startX + Math.cos(cp.angle) * (cp.length * 0.6);
        const midY = startY + Math.sin(cp.angle) * (cp.length * 0.6);
        const endX = midX + (Math.cos(cp.angle) > 0 ? 40 : -40);
        const endY = midY;

        ctx.beginPath();
        ctx.moveTo(startX, startY);
        ctx.lineTo(midX, midY);
        ctx.lineTo(endX, endY);
        ctx.strokeStyle = 'rgba(52, 120, 255, 0.25)';
        ctx.lineWidth = 1.5;
        ctx.stroke();

        // Circuit Node Endpoint
        ctx.beginPath();
        ctx.arc(endX, endY, 3, 0, Math.PI * 2);
        ctx.fillStyle = '#00BFFF';
        ctx.shadowBlur = 8;
        ctx.shadowColor = '#00BFFF';
        ctx.fill();
        ctx.shadowBlur = 0;

        // Traveling pulse on wire
        cp.progress = (cp.progress + 0.008) % 1;
        const pulseX = startX + (endX - startX) * cp.progress;
        const pulseY = startY + (endY - startY) * cp.progress;
        ctx.beginPath();
        ctx.arc(pulseX, pulseY, 2, 0, Math.PI * 2);
        ctx.fillStyle = '#FFFFFF';
        ctx.shadowBlur = 6;
        ctx.shadowColor = '#00BFFF';
        ctx.fill();
        ctx.shadowBlur = 0;
      });

      // Draw Glowing 3D Lemniscate (Infinity Loop)
      const loopPoints = 140;
      const a = 150; // loop scale
      ctx.save();
      ctx.translate(cx, cy);

      // Shadow pass
      ctx.shadowBlur = 25;
      ctx.shadowColor = 'rgba(0, 191, 255, 0.7)';

      // Outer Infinity Glow
      ctx.beginPath();
      for (let i = 0; i <= loopPoints; i++) {
        const t = (i / loopPoints) * Math.PI * 2 + time * 0.5;
        const scale = (a * Math.sqrt(2)) / (Math.sin(t) * Math.sin(t) + 1);
        const x = scale * Math.cos(t);
        const y = scale * Math.sin(t) * Math.cos(t) * 0.85;

        // Subtle 3D tilt
        const z = Math.sin(t * 2 + time) * 20;
        const projX = x * (1 + z / 300);
        const projY = y * (1 + z / 300);

        if (i === 0) ctx.moveTo(projX, projY);
        else ctx.lineTo(projX, projY);
      }

      const grad = ctx.createLinearGradient(-150, -80, 150, 80);
      grad.addColorStop(0, '#00BFFF');
      grad.addColorStop(0.35, '#3478FF');
      grad.addColorStop(0.7, '#7655FF');
      grad.addColorStop(1, '#00BFFF');

      ctx.strokeStyle = grad;
      ctx.lineWidth = 4.5;
      ctx.stroke();

      // Inner Core Accent line
      ctx.lineWidth = 1.5;
      ctx.strokeStyle = '#FFFFFF';
      ctx.shadowBlur = 10;
      ctx.shadowColor = '#FFFFFF';
      ctx.stroke();

      // Central Cyber Shield Visual
      ctx.shadowBlur = 30;
      ctx.shadowColor = '#3478FF';

      // Shield base
      ctx.beginPath();
      const sW = 44;
      const sH = 54;
      ctx.moveTo(0, -sH * 0.8);
      ctx.lineTo(sW, -sH * 0.5);
      ctx.lineTo(sW, sH * 0.1);
      ctx.quadraticCurveTo(sW * 0.8, sH * 0.8, 0, sH);
      ctx.quadraticCurveTo(-sW * 0.8, sH * 0.8, -sW, sH * 0.1);
      ctx.lineTo(-sW, -sH * 0.5);
      ctx.closePath();

      const shieldGrad = ctx.createLinearGradient(0, -sH, 0, sH);
      shieldGrad.addColorStop(0, 'rgba(52, 120, 255, 0.45)');
      shieldGrad.addColorStop(0.5, 'rgba(118, 85, 255, 0.35)');
      shieldGrad.addColorStop(1, 'rgba(8, 11, 32, 0.9)');
      ctx.fillStyle = shieldGrad;
      ctx.fill();

      ctx.strokeStyle = '#00BFFF';
      ctx.lineWidth = 2.5;
      ctx.shadowBlur = 15;
      ctx.shadowColor = '#00BFFF';
      ctx.stroke();

      // Shield Internal Keyhole / Checkmark
      ctx.beginPath();
      ctx.arc(0, -8, 8, 0, Math.PI * 2);
      ctx.fillStyle = '#FFFFFF';
      ctx.shadowBlur = 12;
      ctx.shadowColor = '#00BFFF';
      ctx.fill();

      ctx.beginPath();
      ctx.moveTo(-5, -6);
      ctx.lineTo(5, -6);
      ctx.lineTo(7, 14);
      ctx.lineTo(-7, 14);
      ctx.closePath();
      ctx.fill();

      ctx.restore();

      animationFrameId = requestAnimationFrame(render);
    };

    render();

    return () => {
      cancelAnimationFrame(animationFrameId);
      window.removeEventListener('resize', handleResize);
    };
  }, []);

  return (
    <div className="relative w-full h-[450px] lg:h-[540px] flex items-center justify-center">
      <canvas
        ref={canvasRef}
        className="w-full h-full cursor-pointer transition-transform duration-700 hover:scale-[1.02]"
      />
      {/* Subtle overlay ambient lighting */}
      <div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-72 h-72 rounded-full bg-[#00BFFF]/10 blur-[80px] pointer-events-none" />
      <div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-96 h-96 rounded-full bg-[#7655FF]/10 blur-[100px] pointer-events-none" />
    </div>
  );
};
