"""Neural models that read the raw packet sequence, and self-supervised pretraining."""

from __future__ import annotations

import time

import numpy as np
import torch
from torch import nn
from torch.nn import functional as F

from . import keep
from .data import Flows
from .features import MAX_PACKETS

SAVE_EVERY = 60  # seconds between checkpoints
SIZE_BINS = 64  # pretraining target: which of 64 size buckets a hidden packet fell in


def tokens(f: Flows, prefix: int = MAX_PACKETS) -> torch.Tensor:
    """(flows, 30, 4): size, direction, log gap and a presence flag, all roughly in [-1, 1]."""
    live = np.arange(MAX_PACKETS) < np.minimum(f.length, prefix)[:, None]
    size = np.abs(f.signed.astype(np.float32)) / 1500
    x = np.stack([size, np.sign(f.signed), np.log1p(f.gap.astype(np.float32)) / 11.1, live], 2)
    return torch.from_numpy((x * live[:, :, None]).astype(np.float32))


class Cnn(nn.Module):
    def __init__(self, k: int, d: int = 128):
        super().__init__()
        layers, c = [], 4
        for width, stride in [(3, 1), (3, 1), (3, 2), (3, 1), (3, 2)]:
            layers += [nn.Conv1d(c, d, width, stride, 1), nn.BatchNorm1d(d), nn.ReLU()]
            c = d
        self.body = nn.Sequential(*layers)
        self.head = nn.Sequential(
            nn.Linear(2 * d, 256), nn.ReLU(), nn.Dropout(0.2), nn.Linear(256, k)
        )

    def forward(self, x):
        h = self.body(x.transpose(1, 2))
        return self.head(torch.cat([h.mean(2), h.amax(2)], 1))


class Gru(nn.Module):
    def __init__(self, k: int, d: int = 96):
        super().__init__()
        self.inp = nn.Linear(4, d)
        self.rnn = nn.GRU(d, d, 2, batch_first=True, dropout=0.1, bidirectional=True)
        self.head = nn.Sequential(nn.Dropout(0.2), nn.Linear(2 * d, k))

    def forward(self, x):
        h, _ = self.rnn(self.inp(x))
        live = x[:, :, 3:]
        return self.head((h * live).sum(1) / live.sum(1).clamp(min=1))


class Encoder(nn.Module):
    """A small transformer over packets, usable for classification and for pretraining."""

    def __init__(self, k: int, d: int = 96, layers: int = 3, heads: int = 4):
        super().__init__()
        self.inp = nn.Linear(4, d)
        self.pos = nn.Parameter(torch.randn(1, MAX_PACKETS + 1, d) * 0.02)
        self.cls = nn.Parameter(torch.randn(1, 1, d) * 0.02)
        self.mask = nn.Parameter(torch.randn(d) * 0.02)
        block = nn.TransformerEncoderLayer(d, heads, 3 * d, 0.1, "gelu", True, True)
        self.body = nn.TransformerEncoder(block, layers, enable_nested_tensor=False)
        self.norm = nn.LayerNorm(d)
        self.head = nn.Linear(d, k)
        self.guess = nn.Linear(d, 2 * SIZE_BINS)  # direction and size bucket together

    def encode(self, x, hidden=None):
        h = self.inp(x)
        if hidden is not None:
            h = torch.where(hidden[:, :, None], self.mask, h)
        h = torch.cat([self.cls.expand(len(x), -1, -1), h], 1) + self.pos
        empty = F.pad(x[:, :, 3] == 0, (1, 0), value=False)
        return self.norm(self.body(h, src_key_padding_mask=empty))

    def forward(self, x):
        return self.head(self.encode(x)[:, 0])

    def pretrain_loss(self, x, share: float = 0.3):
        """Hide some packets and predict their size bucket and direction from the rest."""
        live = x[:, :, 3] > 0
        hidden = live & (torch.rand(live.shape) < share)
        size = (x[:, :, 0] * SIZE_BINS).long().clamp(max=SIZE_BINS - 1)
        target = size + SIZE_BINS * (x[:, :, 1] > 0)
        h = self.encode(x, hidden)[:, 1:]
        return F.cross_entropy(self.guess(h[hidden]), target[hidden])


def batch_at(step: int, n: int, size: int, seed: int, cache: dict) -> torch.Tensor:
    """Rows for one step. Depends only on its arguments, so a resumed run sees the same batches."""
    epoch, at = divmod(step, -(-n // size))
    if cache.get("epoch") != epoch:
        rng = torch.Generator().manual_seed(seed * 1_000_003 + epoch)
        cache |= {"epoch": epoch, "order": torch.randperm(n, generator=rng)}
    return cache["order"][at * size : (at + 1) * size]


def optimise(model, step_loss, n: int, epochs: float, lr: float, batch: int, seed: int, name: str):
    """One-cycle training loop shared by pretraining and classification.

    Saves its whole state every minute under ``name`` and continues from there when run again.
    """
    steps = max(1, int(epochs * n / batch))
    opt = torch.optim.AdamW(model.parameters(), lr, weight_decay=0.01)
    plan = torch.optim.lr_scheduler.OneCycleLR(opt, lr, total_steps=steps + 1, pct_start=0.15)
    done, spent, total, cache = 0, 0.0, 0.0, {}
    file = f"{name}.checkpoint"
    if (keep.RUNS / file).exists():
        old = torch.load(keep.RUNS / file, weights_only=True)
        if old["steps"] == steps:
            model.load_state_dict(old["model"])
            opt.load_state_dict(old["opt"])
            plan.load_state_dict(old["plan"])
            torch.set_rng_state(old["rng"])
            done, spent, total = old["done"], old["spent"], old["total"]
            print(f"  {name}: continuing from step {done} of {steps}", flush=True)

    def save(path) -> None:
        torch.save(
            {"model": model.state_dict(), "opt": opt.state_dict(), "plan": plan.state_dict(),
             "rng": torch.get_rng_state(), "done": done, "steps": steps, "total": total,
             "spent": spent + time.time() - start}, path,
        )  # fmt: skip

    start = saved = time.time()
    model.train()
    while done < steps:
        loss = step_loss(batch_at(done, n, batch, seed, cache))
        opt.zero_grad(set_to_none=True)
        loss.backward()
        nn.utils.clip_grad_norm_(model.parameters(), 1.0)
        opt.step()
        plan.step()
        done, total = done + 1, total + loss.item()
        if time.time() - saved > SAVE_EVERY:
            keep.store(file, save)
            saved = time.time()
    spent += time.time() - start
    print(f"  {name}: {steps} steps, mean loss {total / steps:.3f}, {spent:.0f}s", flush=True)
    return model, spent


def fit(model, x, y, name: str, epochs: float = 6, lr: float = 2e-3, seed: int = 0):
    y = torch.as_tensor(y)
    loss = lambda i: F.cross_entropy(model(x[i]), y[i], label_smoothing=0.05)  # noqa: E731
    return optimise(model, loss, len(x), epochs, lr, 512, seed, name)


def pretrain(model: Encoder, x, epochs: float = 3, seed: int = 0):
    return optimise(
        model, lambda i: model.pretrain_loss(x[i]), len(x), epochs, 1e-3, 512, seed, "pretrained"
    )


@torch.inference_mode()
def logits(model, x, batch: int = 4096) -> np.ndarray:
    model.eval()
    return torch.cat([model(b) for b in x.split(batch)]).numpy()
