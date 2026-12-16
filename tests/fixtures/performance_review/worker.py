import time


def pause():
    time.sleep(1)


async def direct():
    time.sleep(1)


async def indirect():
    pause()
