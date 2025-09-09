#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <sys/mman.h>
#include <dlfcn.h>
#include <unistd.h>
#include <errno.h>

#include "libgotoku.h"

#define MAIN_OFFSET 0x16c89

gotoku_t answer;
uintptr_t got_offset[200] =
    {0x1c2b0,
     0x1d510,
     0x1c240,
     0x1d538,
     0x1c408,
     0x1d6b0,
     0x1c3d8,
     0x1d1a0,
     0x1e4c0,
     0x1d7f8,
     0x1c528,
     0x1d830,
     0x1c560,
     0x1d868,
     0x1c818,
     0x1dad8,
     0x1c898,
     0x1db70,
     0x1c888,
     0x1c048,
     0x1d348,
     0x1c078,
     0x1d378,
     0x1c0a8,
     0x1d398,
     0x1c318,
     0x1d610,
     0x1c390,
     0x1d698,
     0x1e190,
     0x1ced8,
     0x1e1e8,
     0x1cee8,
     0x1e210,
     0x1cf40,
     0x1e250,
     0x1d148,
     0x1e438,
     0x1d1e8,
     0x1c9b0,
     0x1dc78,
     0x1c9c0,
     0x1dcd8,
     0x1c9e0,
     0x1dcf0,
     0x1ca10,
     0x1dd20,
     0x1ccb8,
     0x1dfc0,
     0x1c9b8,
     0x1dcb8,
     0x1ca00,
     0x1dd00,
     0x1c978,
     0x1dc58,
     0x1c988,
     0x1dc70,
     0x1ca28,
     0x1dd48,
     0x1d7d0,
     0x1c530,
     0x1d838,
     0x1c4c0,
     0x1d768,
     0x1c4e0,
     0x1d780,
     0x1c568,
     0x1d870,
     0x1c4f8,
     0x1d380,
     0x1c050,
     0x1d2d8,
     0x1c008,
     0x1d300,
     0x1c018,
     0x1d3a0,
     0x1c0e0,
     0x1d350,
     0x1c040,
     0x1e218,
     0x1cea8,
     0x1e158,
     0x1cec0,
     0x1e178,
     0x1cf50,
     0x1e260,
     0x1cee0,
     0x1e1e0,
     0x1cdb0,
     0x1dc50,
     0x1c980,
     0x1dc68,
     0x1ca20,
     0x1dd40,
     0x1c9c8,
     0x1dc98,
     0x1c8e0,
     0x1dba0,
     0x1ca18,
     0x1e038,
     0x1ccd8,
     0x1dfb8,
     0x1ce70,
     0x1e108,
     0x1cde0,
     0x1e140,
     0x1ceb0,
     0x1e150,
     0x1ceb8,
     0x1e478,
     0x1d140,
     0x1e480,
     0x1d158,
     0x1e430,
     0x1d2b0,
     0x1e568,
     0x1d248,
     0x1e590,
     0x1d2d0,
     0x1d660,
     0x1c340,
     0x1d620,
     0x1c358,
     0x1d640,
     0x1c308,
     0x1d750,
     0x1c468,
     0x1d700,
     0x1c480,
     0x1db00,
     0x1c858,
     0x1db18,
     0x1c810,
     0x1db28,
     0x1c820,
     0x1dad0,
     0x1c948,
     0x1dc10,
     0x1c900,
     0x1ce50,
     0x1dff0,
     0x1cd00,
     0x1e008,
     0x1ccb0,
     0x1e030,
     0x1ccd0,
     0x1dfb0,
     0x1ce68,
     0x1e100,
     0x1cda0,
     0x1e148,
     0x1ce88,
     0x1e120,
     0x1ce28,
     0x1e130,
     0x1ce08,
     0x1e0e0,
     0x1cf10,
     0x1e230,
     0x1e5a8,
     0x1d2b8,
     0x1e580,
     0x1d278,
     0x1e598,
     0x1d260,
     0x1e558,
     0x1d388,
     0x1c080,
     0x1d250,
     0x1c4b0,
     0x1d738,
     0x1c460,
     0x1d748,
     0x1c440,
     0x1d720,
     0x1c520,
     0x1d840,
     0x1c428,
     0x1d828,
     0x1dc18,
     0x1c930,
     0x1dc30,
     0x1c918,
     0x1dbf8,
     0x1c9d8,
     0x1dd08,
     0x1c908,
     0x1dcf8,
     0x1ca60,
     0x1e128,
     0x1ce00,
     0x1e0d8,
     0x1cf08,
     0x1e228,
     0x1cde8,
     0x1e208,
     0x1cf80,
     0x1e248,
     0x1cf48,
     0x1de50};

int check(int index, gotoku_t *board)
{
    int row = index / 9;    // calculate row
    int column = index % 9; // calculate col

    for (int i = 1; i < 9; i++)
    {
        // check numbers in same col
        if (board->board[(row + i) % 9][column] == board->board[row][column])
        {
            return 0;
        }
        // check numbers in same row
        if (board->board[row][(column + i) % 9] == board->board[row][column])
        {
            return 0;
        }
    }

    int start_row = row - row % 3;          // top row in square
    int start_column = column - column % 3; // left col in square

    for (int i = 0; i < 3; i++)
    {
        for (int j = 0; j < 3; j++)
        {
            // check numbers in square
            if (board->board[start_row + i][start_column + j] == board->board[row][column] &&
                (start_row + i != row || start_column + j != column))
            {
                return 0;
            }
        }
    }

    // pass
    return 1;
}

int solve(int index, gotoku_t *board)
{
    if (index >= 81)
    {
        // all number filled, return true
        return 1;
    }
    if (board->board[index / 9][index % 9])
    {
        // number already filled, solve the next number
        return solve(index + 1, board);
    }
    else
    {
        for (int i = 1; i <= 9; i++)
        {
            // try 1 ~ 4
            board->board[index / 9][index % 9] = i;
            // check whether i is valid in sudoku
            // if check pass, solve the next number
            if (check(index, board) && solve(index + 1, board))
            {
                return 1;
            }
        }
    }
    // set value to 0 to mark it as empty
    board->board[index / 9][index % 9] = 0;
    // solve failed
    return 0;
}

void modify_got_entry(uintptr_t got_offset, uintptr_t function_ptr)
{
    // 修改 GOT，使其指向新的函式
    void **got_entry_ptr = (void **)got_offset;
    *got_entry_ptr = (void *)function_ptr;
}

gotoku_t *
game_load(const char *fn)
{
    static gotoku_t *(*orig_game_load)(const char *) = NULL;
    orig_game_load = dlsym(RTLD_NEXT, "game_load");

    // 呼叫原本的 game_load
    gotoku_t *gt = orig_game_load(fn);

    // 在 fclose(fp); fprintf(stderr, GAMEPFX "game loaded\n"); 之前插入你的程式碼
    if (gt)
    {
        printf("UP113_GOT_PUZZLE_CHALLENGE\n");
        printf("SOLVER: _main = %p\n", game_get_ptr());

        answer.x = gt->x;
        answer.y = gt->y;
        for (int i = 0; i < 9; i++)
        {
            for (int j = 0; j < 9; j++)
            {
                answer.board[i][j] = gt->board[i][j];
            }
        }

        solve(0, &answer);

        void *handle = dlopen("./libgotoku.so", RTLD_LAZY);
        if (!handle)
        {
            fprintf(stderr, "%s\n", dlerror());
            return NULL;
        }
        dlerror();

        uintptr_t base_addr = (uintptr_t)game_get_ptr() - MAIN_OFFSET;
        uintptr_t target_addr;
        int count = 0;
        for (int i = 0; i < 9; i++)
        {
            for (int j = 0; j < 9; j++)
            {
                target_addr = base_addr + got_offset[count++];
                switch (answer.board[i][j])
                {
                case 1:
                    modify_got_entry(target_addr, (uintptr_t)dlsym(handle, "gop_fill_1"));
                    break;
                case 2:
                    modify_got_entry(target_addr, (uintptr_t)dlsym(handle, "gop_fill_2"));
                    break;
                case 3:
                    modify_got_entry(target_addr, (uintptr_t)dlsym(handle, "gop_fill_3"));
                    break;
                case 4:
                    modify_got_entry(target_addr, (uintptr_t)dlsym(handle, "gop_fill_4"));
                    break;
                case 5:
                    modify_got_entry(target_addr, (uintptr_t)dlsym(handle, "gop_fill_5"));
                    break;
                case 6:
                    modify_got_entry(target_addr, (uintptr_t)dlsym(handle, "gop_fill_6"));
                    break;
                case 7:
                    modify_got_entry(target_addr, (uintptr_t)dlsym(handle, "gop_fill_7"));
                    break;
                case 8:
                    modify_got_entry(target_addr, (uintptr_t)dlsym(handle, "gop_fill_8"));
                    break;
                case 9:
                    modify_got_entry(target_addr, (uintptr_t)dlsym(handle, "gop_fill_9"));
                    break;
                default:
                    break;
                }
                target_addr = base_addr + got_offset[count++];
                modify_got_entry(target_addr, (uintptr_t)dlsym(handle, "gop_right"));
            }
            target_addr = base_addr + got_offset[count++];
            modify_got_entry(target_addr, (uintptr_t)dlsym(handle, "gop_down"));
        }
    }

    return gt;
}